/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* the vrrp key of the interfaces of a YAML config */

#include <vrrp/vrrp.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/interface/cli_types.h>

typedef struct
{
  u8 *interface;
  u32 priority;
} vrrp_config_track_t;

typedef struct
{
  u32 vr_id;
  u32 priority;
  u32 interval;
  u8 preempt, accept_mode, unicast, enable;
  ip_address_t *addresses;
  ip_address_t *peers;
  vrrp_config_track_t *track;
} vrrp_config_vr_t;

typedef struct
{
  vrrp_config_vr_t *vrs;
} vrrp_config_t;

static clib_config_field_t vrrp_config_track_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("interface", vrrp_config_track_t, interface, clib_config_type_string,
		     .required = 1, .help = "interface whose state is tracked"),
  CLIB_CONFIG_VALUE ("priority", vrrp_config_track_t, priority, clib_config_type_uint,
		     .required = 1, .min = 1, .max = 254,
		     .help = "priority which is taken from the router when the interface is down, "
			     "less than the priority of the router"));

static clib_config_field_t vrrp_config_vr_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("vr-id", vrrp_config_vr_t, vr_id, clib_config_type_uint, .required = 1,
		     .min = 1, .max = 255, .help = "virtual router ID"),
  CLIB_CONFIG_VALUE ("priority", vrrp_config_vr_t, priority, clib_config_type_uint, .def = "100",
		     .min = 1, .max = 255, .help = "priority, 255 is the owner of the addresses"),
  CLIB_CONFIG_VALUE ("interval-cs", vrrp_config_vr_t, interval, clib_config_type_uint, .def = "100",
		     .max = 65535, .help = "interval of the advertisements in centiseconds"),
  CLIB_CONFIG_VALUE ("preempt", vrrp_config_vr_t, preempt, clib_config_type_bool, .def = "true",
		     .help = "a backup with a higher priority takes over from the master"),
  CLIB_CONFIG_VALUE ("accept-mode", vrrp_config_vr_t, accept_mode, clib_config_type_bool,
		     .help = "the master accepts packets for the addresses while it is not their "
			     "owner"),
  CLIB_CONFIG_VALUE ("unicast", vrrp_config_vr_t, unicast, clib_config_type_bool,
		     .help = "send the advertisements to the peers instead of the multicast group"),
  CLIB_CONFIG_VALUE ("enable", vrrp_config_vr_t, enable, clib_config_type_bool, .def = "true",
		     .help = "run the protocol of the router"),
  CLIB_CONFIG_LIST ("addresses", vrrp_config_vr_t, addresses, ip_address_t,
		    vnet_config_type_ip_address, .required = 1,
		    .help = "virtual addresses, all IPv4 or all IPv6"),
  CLIB_CONFIG_LIST ("peers", vrrp_config_vr_t, peers, ip_address_t, vnet_config_type_ip_address,
		    .help = "addresses of the other routers, for unicast"),
  CLIB_CONFIG_LIST_OF_SECTIONS ("track-interfaces", vrrp_config_vr_t, track, vrrp_config_track_t,
				vrrp_config_track_fields,
				.help = "interfaces which lower the priority when they are down"));

static clib_config_field_t vrrp_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_LIST_OF_SECTIONS (
  "routers", vrrp_config_t, vrs, vrrp_config_vr_t, vrrp_config_vr_fields, .whole = 1,
  .help = "virtual routers of the interface"));

static clib_error_t *
vrrp_config_apply_vr (vlib_main_t *vm, u32 sw_if_index, vrrp_config_vr_t *c)
{
  vrrp_vr_config_t vc = {
    .sw_if_index = sw_if_index,
    .vr_id = c->vr_id,
    .priority = c->priority,
    .adv_interval = c->interval,
  };
  vrrp_vr_key_t key = {
    .sw_if_index = sw_if_index,
    .vr_id = c->vr_id,
  };
  ip46_address_t addr, *peers = 0;
  vrrp_vr_tracking_if_t *track = 0;
  vrrp_config_track_t *t;
  ip_address_t *a;
  clib_error_t *err = 0;
  vrrp_vr_t *vr;
  int rv;

  if (c->preempt)
    vc.flags |= VRRP_VR_PREEMPT;
  if (c->accept_mode)
    vc.flags |= VRRP_VR_ACCEPT;
  if (c->unicast)
    vc.flags |= VRRP_VR_UNICAST;
  if (ip_addr_version (&c->addresses[0]) == AF_IP6)
    vc.flags |= VRRP_VR_IPV6;
  key.is_ipv6 = !!(vc.flags & VRRP_VR_IPV6);

  if (!c->unicast && vec_len (c->peers))
    return clib_error_return (0, "peers are for unicast");
  if (c->unicast && !vec_len (c->peers))
    return clib_error_return (0, "unicast needs peers");

  vec_foreach (a, c->addresses)
    {
      if (ip_addr_version (a) != ip_addr_version (&c->addresses[0]))
	{
	  err = clib_error_return (0, "addresses are not of the same address family");
	  goto done;
	}
      ip_address_to_46 (a, &addr);
      vec_add1 (vc.vr_addrs, addr);
    }
  vec_foreach (a, c->peers)
    {
      if (ip_addr_version (a) != ip_addr_version (&c->addresses[0]))
	{
	  err = clib_error_return (0, "peers are not of the same address family as addresses");
	  goto done;
	}
      ip_address_to_46 (a, &addr);
      vec_add1 (peers, addr);
    }

  rv = vrrp_vr_add_del (1, &vc, 0);
  if (rv == VNET_API_ERROR_ADDRESS_NOT_FOUND_FOR_INTERFACE)
    err = clib_error_return (0, "priority 255 needs the addresses on the interface, they have to "
				"be given before vrrp");
  else if (rv)
    err = clib_error_return (0, "failed to add the router: %U", format_vnet_api_errno, rv);
  if (err)
    goto done;

  if (vec_len (peers) && (rv = vrrp_vr_set_peers (&key, peers)))
    {
      err = clib_error_return (0, "failed to set the peers: %U", format_vnet_api_errno, rv);
      goto done;
    }

  vec_foreach (t, c->track)
    {
      vrrp_vr_tracking_if_t ti = {};

      if (!clib_config_unformat (t->interface, vec_len (t->interface), "%U",
				 unformat_vnet_sw_interface, vnet_get_main (), &ti.sw_if_index))
	{
	  err = clib_error_return (0, "interface %v does not exist", t->interface);
	  goto done;
	}
      if (t->priority >= c->priority)
	{
	  err = clib_error_return (0, "priority of %v is not less than the one of the router",
				   t->interface);
	  goto done;
	}
      ti.priority = t->priority;
      vec_add1 (track, ti);
    }
  if (vec_len (track))
    {
      vr = vrrp_vr_lookup (sw_if_index, c->vr_id, key.is_ipv6);
      if ((rv = vrrp_vr_tracking_ifs_add_del (vr, track, 1)))
	{
	  err =
	    clib_error_return (0, "failed to track the interfaces: %U", format_vnet_api_errno, rv);
	  goto done;
	}
    }

  if (c->enable && (rv = vrrp_vr_start_stop (1, &key)))
    err = clib_error_return (0, "failed to start the router: %U", format_vnet_api_errno, rv);

done:
  vec_free (vc.vr_addrs);
  vec_free (peers);
  vec_free (track);
  return err;
}

static clib_error_t *
vrrp_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  vrrp_config_t *c = data;
  vrrp_config_vr_t *vr;
  clib_error_t *err;

  vec_foreach (vr, c->vrs)
    if ((err = vrrp_config_apply_vr (vm, sw_if_index, vr)))
      {
	clib_error_t *e = clib_error_return (0, "vr-id %u: %v", vr->vr_id, err->what);

	clib_error_free (err);
	return e;
      }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (vrrp_config_extension) = {
  .name = "vrrp",
  .help = "virtual routers of the interface, given after its addresses",
  .fields = vrrp_config_fields,
  .data_size = sizeof (vrrp_config_t),
  .opaque = vrrp_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
