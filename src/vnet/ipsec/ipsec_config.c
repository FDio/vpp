/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vnet/vnet.h>
#include <vnet/ip/config_types.h>
#include <vnet/interface/config.h>
#include <vnet/ipsec/ipsec.h>
#include <vnet/ipsec/ipsec_tun.h>
#include <vnet/ipsec/ipsec_itf.h>

static clib_config_choice_t ipsec_config_crypto_alg_choices[] = {
#define _(v, f, s) { s, IPSEC_CRYPTO_ALG_##f },
  foreach_ipsec_crypto_alg
#undef _
  {},
};

static clib_config_choice_t ipsec_config_integ_alg_choices[] = {
#define _(v, f, s) { s, IPSEC_INTEG_ALG_##f },
  foreach_ipsec_integ_alg
#undef _
  {},
};

static clib_config_choice_t ipsec_config_dscp_choices[] = {
#define _(v, n) { #n, IP_DSCP_##n },
  foreach_ip_dscp
#undef _
  {},
};

static clib_config_choice_t ipsec_config_tunnel_flag_choices[] = {
#define _(a, s, v) { s, TUNNEL_ENCAP_DECAP_FLAG_##a },
  foreach_tunnel_encap_decap_flag
#undef _
  {},
};

typedef struct
{
  ip_address_t src, dst;
  u32 table_id, hop_limit, mode, *flags;
  ip_dscp_t dscp;
  u8 track_mtu;
} ipsec_sa_tunnel_config_t;

typedef struct
{
  u32 id, spi, salt, protocol, crypto_alg, integ_alg, *flags;
  u8 *crypto_key, *integ_key;
  u32 anti_replay_size, udp_src_port, udp_dst_port;
  ipsec_sa_tunnel_config_t tunnel;
} ipsec_sa_config_t;

static clib_config_field_t ipsec_sa_tunnel_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("src", ipsec_sa_tunnel_config_t, src, vnet_config_type_ip_address,
		     .required = 1, .help = "tunnel source address"),
  CLIB_CONFIG_VALUE ("dst", ipsec_sa_tunnel_config_t, dst, vnet_config_type_ip_address,
		     .required = 1, .help = "tunnel destination address"),
  CLIB_CONFIG_VALUE ("table-id", ipsec_sa_tunnel_config_t, table_id, clib_config_type_uint,
		     .help = "table of the tunnel destination"),
  CLIB_CONFIG_VALUE ("hop-limit", ipsec_sa_tunnel_config_t, hop_limit, clib_config_type_uint,
		     .max = 255, .help = "hop limit of the outer header, 0 is the default"),
  CLIB_CONFIG_VALUE ("dscp", ipsec_sa_tunnel_config_t, dscp, clib_config_type_enum, .def = "CS0",
		     .choices = ipsec_config_dscp_choices,
		     .help = "DSCP of the outer header if it is not copied"),
  CLIB_CONFIG_VALUE ("mode", ipsec_sa_tunnel_config_t, mode, clib_config_type_enum, .def = "p2p",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "p2p", TUNNEL_MODE_P2P },
			 { "p2mp", TUNNEL_MODE_MP },
			 {},
		       },
		     .help = "point to point or point to multipoint"),
  CLIB_CONFIG_LIST ("flags", ipsec_sa_tunnel_config_t, flags, u32, clib_config_type_enum,
		    .choices = ipsec_config_tunnel_flag_choices, .help = "encap and decap flags"),
  CLIB_CONFIG_VALUE ("track-mtu", ipsec_sa_tunnel_config_t, track_mtu, clib_config_type_bool,
		     .help = "track the MTU of the path to the destination"));

static clib_config_field_t ipsec_sa_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("spi", ipsec_sa_config_t, spi, clib_config_type_uint, .required = 1,
		     .help = "security parameter index"),
  CLIB_CONFIG_VALUE ("protocol", ipsec_sa_config_t, protocol, clib_config_type_enum, .def = "esp",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "esp", IPSEC_PROTOCOL_ESP },
			 { "ah", IPSEC_PROTOCOL_AH },
			 {},
		       },
		     .help = "IPsec protocol"),
  CLIB_CONFIG_VALUE ("crypto-alg", ipsec_sa_config_t, crypto_alg, clib_config_type_enum,
		     .def = "none", .choices = ipsec_config_crypto_alg_choices,
		     .help = "crypto algorithm"),
  CLIB_CONFIG_VALUE ("crypto-key", ipsec_sa_config_t, crypto_key, clib_config_type_hex,
		     .help = "crypto key as a hex string"),
  CLIB_CONFIG_VALUE ("integ-alg", ipsec_sa_config_t, integ_alg, clib_config_type_enum,
		     .def = "none", .choices = ipsec_config_integ_alg_choices,
		     .help = "integrity algorithm"),
  CLIB_CONFIG_VALUE ("integ-key", ipsec_sa_config_t, integ_key, clib_config_type_hex,
		     .help = "integrity key as a hex string"),
  CLIB_CONFIG_VALUE ("salt", ipsec_sa_config_t, salt, clib_config_type_uint,
		     .help = "salt of AEAD algorithms"),
  CLIB_CONFIG_LIST ("flags", ipsec_sa_config_t, flags, u32, clib_config_type_enum,
		    .choices =
		      (clib_config_choice_t[]) {
			{ "inbound", IPSEC_SA_FLAG_IS_INBOUND },
			{ "use-anti-replay", IPSEC_SA_FLAG_USE_ANTI_REPLAY },
			{ "use-esn", IPSEC_SA_FLAG_USE_ESN },
			{ "udp-encap", IPSEC_SA_FLAG_UDP_ENCAP },
			{ "async", IPSEC_SA_FLAG_IS_ASYNC },
			{},
		      },
		    .help = "flags of the SA"),
  CLIB_CONFIG_VALUE ("anti-replay-size", ipsec_sa_config_t, anti_replay_size, clib_config_type_uint,
		     .help = "anti-replay window size, enables anti-replay, 0 is the default"),
  CLIB_CONFIG_VALUE ("udp-src-port", ipsec_sa_config_t, udp_src_port, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 65535, .help = "UDP source port of UDP encap"),
  CLIB_CONFIG_VALUE ("udp-dst-port", ipsec_sa_config_t, udp_dst_port, clib_config_type_uint,
		     .absent_is_ones = 1, .max = 65535,
		     .help = "UDP destination port of UDP encap"),
  CLIB_CONFIG_SECTION ("tunnel", ipsec_sa_config_t, tunnel, ipsec_sa_tunnel_config_fields,
		       .help = "outer header of a tunnel mode SA, transport mode if absent"));

static clib_error_t *
ipsec_sa_config_add (ipsec_sa_config_t *c)
{
  ipsec_sa_flags_t flags = IPSEC_SA_FLAG_NONE;
  ipsec_sa_tunnel_config_t *t = &c->tunnel;
  ipsec_key_t ck = {}, ik = {};
  tunnel_t tun = {};
  u32 *f, sai;
  int rv;

  if (vec_len (c->crypto_key) > IPSEC_KEY_MAX_LEN || vec_len (c->integ_key) > IPSEC_KEY_MAX_LEN)
    return clib_error_return (0, "keys are longer than %u bytes", IPSEC_KEY_MAX_LEN);

  ipsec_mk_key (&ck, c->crypto_key, vec_len (c->crypto_key));
  ipsec_mk_key (&ik, c->integ_key, vec_len (c->integ_key));

  vec_foreach (f, c->flags)
    flags |= *f;
  if (c->anti_replay_size)
    flags |= IPSEC_SA_FLAG_USE_ANTI_REPLAY;

  if (!ip_address_is_zero (&t->src))
    {
      if (ip_addr_version (&t->src) != ip_addr_version (&t->dst))
	return clib_error_return (0, "tunnel src and dst are not of the same address family");

      tun = (tunnel_t) {
	.t_src = t->src,
	.t_dst = t->dst,
	.t_table_id = t->table_id,
	.t_hop_limit = t->hop_limit,
	.t_dscp = t->dscp,
	.t_mode = t->mode,
	.t_flags = t->track_mtu ? TUNNEL_FLAG_TRACK_MTU : TUNNEL_FLAG_NONE,
      };
      vec_foreach (f, t->flags)
	tun.t_encap_decap_flags |= *f;

      flags |= IPSEC_SA_FLAG_IS_TUNNEL;
      if (ip_addr_version (&t->src) == AF_IP6)
	flags |= IPSEC_SA_FLAG_IS_TUNNEL_V6;
    }

  rv = ipsec_sa_add_and_lock (c->id, c->spi, c->protocol, c->crypto_alg, &ck, c->integ_alg, &ik,
			      flags, NULL, clib_host_to_net_u32 (c->salt), c->udp_src_port,
			      c->udp_dst_port, c->anti_replay_size, &tun, &sai);
  if (rv)
    return clib_error_return (0, "failed to add the SA: %U", format_vnet_api_errno, rv);
  return 0;
}

static clib_error_t *
ipsec_sas_config_apply (ipsec_sa_config_t *sas)
{
  ipsec_sa_config_t *c;
  clib_error_t *err;

  vec_foreach (c, sas)
    if ((err = ipsec_sa_config_add (c)))
      {
	clib_error_t *e = clib_error_return (0, "%u: %v", c->id, err->what);

	clib_error_free (err);
	return e;
      }
  return 0;
}

typedef struct
{
  u32 outbound, priority, action, sa;
  u8 protocol, ip6;
  vnet_config_ip_range_t local_ip, remote_ip;
  clib_config_range_t local_ports, remote_ports;
} ipsec_policy_config_t;

typedef struct
{
  u32 id;
  ipsec_policy_config_t *policies;
} ipsec_spd_config_t;

static clib_config_choice_t ipsec_config_policy_action_choices[] = {
#define _(v, f, s) { s, IPSEC_POLICY_ACTION_##f },
  foreach_ipsec_policy_action
#undef _
  {},
};

static clib_config_field_t ipsec_policy_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("direction", ipsec_policy_config_t, outbound, clib_config_type_enum,
		     .def = "inbound",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "inbound", 0 },
			 { "outbound", 1 },
			 {},
		       },
		     .help = "packets received or sent"),
  CLIB_CONFIG_VALUE ("priority", ipsec_policy_config_t, priority, clib_config_type_uint,
		     .max = CLIB_I32_MAX, .help = "policies of higher priority match first"),
  CLIB_CONFIG_VALUE ("action", ipsec_policy_config_t, action, clib_config_type_enum,
		     .def = "bypass", .choices = ipsec_config_policy_action_choices,
		     .help = "what is done with matching packets"),
  CLIB_CONFIG_VALUE ("sa", ipsec_policy_config_t, sa, clib_config_type_uint,
		     .help = "id of the SA of the protect action"),
  CLIB_CONFIG_VALUE ("protocol", ipsec_policy_config_t, protocol, clib_config_type_uint,
		     .absent_is_ones = 1, .help = "IP protocol number, any if absent"),
  CLIB_CONFIG_VALUE ("ip6", ipsec_policy_config_t, ip6, clib_config_type_bool,
		     .help = "IPv6 policy, also given by the address ranges"),
  CLIB_CONFIG_VALUE ("local-ip-range", ipsec_policy_config_t, local_ip, vnet_config_type_ip_range,
		     .help = "local addresses, all if absent"),
  CLIB_CONFIG_VALUE ("remote-ip-range", ipsec_policy_config_t, remote_ip, vnet_config_type_ip_range,
		     .help = "remote addresses, all if absent"),
  CLIB_CONFIG_VALUE ("local-port-range", ipsec_policy_config_t, local_ports, clib_config_type_range,
		     .def = "0-65535", .max = 65535, .help = "local ports"),
  CLIB_CONFIG_VALUE ("remote-port-range", ipsec_policy_config_t, remote_ports,
		     clib_config_type_range, .def = "0-65535", .max = 65535,
		     .help = "remote ports"));

static clib_config_field_t ipsec_spd_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_LIST_OF_SECTIONS ("policies", ipsec_spd_config_t, policies, ipsec_policy_config_t,
				ipsec_policy_config_fields, .help = "policies of the SPD"));

/* all addresses of the family if the range is not given */
static void
ipsec_policy_config_range (vnet_config_ip_range_t *c, ip46_address_range_t *r, int is_ip6)
{
  if (ip_address_is_zero (&c->stop))
    {
      clib_memset (is_ip6 ? (void *) &r->stop.ip6 : &r->stop.ip4, 0xff, is_ip6 ? 16 : 4);
      return;
    }
  ip_address_to_46 (&c->start, &r->start);
  ip_address_to_46 (&c->stop, &r->stop);
}

static clib_error_t *
ipsec_policy_config_add (vlib_main_t *vm, u32 spd_id, ipsec_policy_config_t *c)
{
  ipsec_policy_t p = {
    .id = spd_id,
    .priority = c->priority,
    .policy = c->action,
    .sa_id = c->sa,
    .protocol = c->protocol,
    .lport = { .start = c->local_ports.start, .stop = c->local_ports.stop },
    .rport = { .start = c->remote_ports.start, .stop = c->remote_ports.stop },
  };
  u32 stat_index;
  int rv;

  p.is_ipv6 = c->ip6;
  if (!ip_address_is_zero (&c->local_ip.stop))
    p.is_ipv6 = ip_addr_version (&c->local_ip.start) == AF_IP6;
  if (!ip_address_is_zero (&c->remote_ip.stop))
    {
      int is_ip6 = ip_addr_version (&c->remote_ip.start) == AF_IP6;

      if (!ip_address_is_zero (&c->local_ip.stop) && is_ip6 != p.is_ipv6)
	return clib_error_return (0, "the address ranges are not of the same address family");
      p.is_ipv6 = is_ip6;
    }

  if (c->action == IPSEC_POLICY_ACTION_RESOLVE)
    return clib_error_return (0, "action resolve is not supported");
  if (c->action == IPSEC_POLICY_ACTION_PROTECT && !c->sa)
    return clib_error_return (0, "sa is required by action protect");

  ipsec_policy_config_range (&c->local_ip, &p.laddr, p.is_ipv6);
  ipsec_policy_config_range (&c->remote_ip, &p.raddr, p.is_ipv6);

  if (ipsec_policy_mk_type (c->outbound, p.is_ipv6, p.policy, &p.type))
    return clib_error_return (0, "the action is not supported in this direction");

  rv = ipsec_add_del_policy (vm, &p, 1 /* is_add */, &stat_index);
  if (rv)
    return clib_error_return (0, "failed to add the policy: %U", format_vnet_api_errno, rv);
  return 0;
}

static clib_error_t *
ipsec_spds_config_apply (vlib_main_t *vm, ipsec_spd_config_t *spds)
{
  ipsec_spd_config_t *spd;
  ipsec_policy_config_t *c;
  clib_error_t *err;
  int rv;

  vec_foreach (spd, spds)
    {
      rv = ipsec_add_del_spd (vm, spd->id, 1 /* is_add */);
      if (rv)
	return clib_error_return (0, "%u: failed to add the SPD: %U", spd->id,
				  format_vnet_api_errno, rv);

      vec_foreach (c, spd->policies)
	if ((err = ipsec_policy_config_add (vm, spd->id, c)))
	  {
	    clib_error_t *e = clib_error_return (0, "%u: policies[%u]: %v", spd->id,
						 (u32) (c - spd->policies), err->what);

	    clib_error_free (err);
	    return e;
	  }
    }
  return 0;
}

typedef struct
{
  u32 num_buckets;
} ipsec_tun_table_config_t;

typedef struct
{
  u8 fp_ip4_out, fp_ip6_out, fp_ip4_in, fp_ip6_in;
  u32 fp_num_buckets;
  u8 flow_cache_out, flow_cache_in;
  u32 out_hash_buckets, in_hash_buckets;
  ipsec_tun_table_config_t ip4, ip6;
  u32 handoff_queue_size;
  ipsec_sa_config_t *sas;
  ipsec_spd_config_t *spds;
} ipsec_config_t;

static clib_config_field_t ipsec_tun_table_config_fields[] = CLIB_CONFIG_FIELDS (CLIB_CONFIG_VALUE (
  "num-buckets", ipsec_tun_table_config_t, num_buckets, clib_config_type_uint, .absent_is_ones = 1,
  .min = 1, .help = "number of buckets of the table, the default if absent"));

static clib_config_field_t ipsec_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("ipv4-outbound-spd-fast-path", ipsec_config_t, fp_ip4_out,
		     clib_config_type_bool, .help = "fast path lookup of outbound IPv4 policies"),
  CLIB_CONFIG_VALUE ("ipv6-outbound-spd-fast-path", ipsec_config_t, fp_ip6_out,
		     clib_config_type_bool, .help = "fast path lookup of outbound IPv6 policies"),
  CLIB_CONFIG_VALUE ("ipv4-inbound-spd-fast-path", ipsec_config_t, fp_ip4_in, clib_config_type_bool,
		     .help = "fast path lookup of inbound IPv4 policies"),
  CLIB_CONFIG_VALUE ("ipv6-inbound-spd-fast-path", ipsec_config_t, fp_ip6_in, clib_config_type_bool,
		     .help = "fast path lookup of inbound IPv6 policies"),
  CLIB_CONFIG_VALUE ("spd-fast-path-num-buckets", ipsec_config_t, fp_num_buckets,
		     clib_config_type_uint, .def = "256", .min = 1,
		     .help = "number of buckets of fast path lookups, rounded up to a power of 2"),
  CLIB_CONFIG_VALUE ("ipv4-outbound-spd-flow-cache", ipsec_config_t, flow_cache_out,
		     clib_config_type_bool,
		     .help = "flow cache of outbound IPv4 policies, not with the fast path"),
  CLIB_CONFIG_VALUE ("ipv4-inbound-spd-flow-cache", ipsec_config_t, flow_cache_in,
		     clib_config_type_bool,
		     .help = "flow cache of inbound IPv4 policies, not with the fast path"),
  CLIB_CONFIG_VALUE ("ipv4-outbound-spd-hash-buckets", ipsec_config_t, out_hash_buckets,
		     clib_config_type_uint, .def = "4194304", .min = 1,
		     .help = "size of the outbound flow cache, rounded up to a power of 2"),
  CLIB_CONFIG_VALUE ("ipv4-inbound-spd-hash-buckets", ipsec_config_t, in_hash_buckets,
		     clib_config_type_uint, .def = "4194304", .min = 1,
		     .help = "size of the inbound flow cache, rounded up to a power of 2"),
  CLIB_CONFIG_SECTION ("ip4", ipsec_config_t, ip4, ipsec_tun_table_config_fields,
		       .help = "table of IPv4 tunnels"),
  CLIB_CONFIG_SECTION ("ip6", ipsec_config_t, ip6, ipsec_tun_table_config_fields,
		       .help = "table of IPv6 tunnels"),
  CLIB_CONFIG_VALUE ("async-handoff-queue-size", ipsec_config_t, handoff_queue_size,
		     clib_config_type_uint,
		     .help = "size of the async handoff queues, 0 is default"),
  CLIB_CONFIG_MAP ("security-associations", ipsec_config_t, sas, ipsec_sa_config_t, id,
		   clib_config_type_uint, ipsec_sa_config_fields,
		   .help = "SAs keyed by their ids, added before the interfaces they protect"),
  CLIB_CONFIG_MAP ("security-policy-databases", ipsec_config_t, spds, ipsec_spd_config_t, id,
		   clib_config_type_uint, ipsec_spd_config_fields,
		   .help = "SPDs keyed by their ids, with their policies"));

static clib_error_t *
ipsec_yaml_config_apply (vlib_main_t *vm, void *data)
{
  ipsec_config_t *c = data;
  ipsec_main_t *im = &ipsec_main;

  im->fp_spd_ipv4_out_is_enabled = c->fp_ip4_out;
  im->fp_spd_ipv6_out_is_enabled = c->fp_ip6_out;
  im->fp_spd_ipv4_in_is_enabled = c->fp_ip4_in;
  im->fp_spd_ipv6_in_is_enabled = c->fp_ip6_in;
  im->fp_lookup_hash_buckets = 1ULL << max_log2 (c->fp_num_buckets);
  im->output_flow_cache_flag = c->flow_cache_out && !c->fp_ip4_out;
  im->input_flow_cache_flag = c->flow_cache_in && !c->fp_ip4_in;
  im->ipsec4_out_spd_hash_num_buckets = 1ULL << max_log2 (c->out_hash_buckets);
  im->ipsec4_in_spd_hash_num_buckets = 1ULL << max_log2 (c->in_hash_buckets);
  im->handoff_queue_size = c->handoff_queue_size;

  if (c->ip4.num_buckets != ~0)
    ipsec_tun_table_init (AF_IP4, 0, c->ip4.num_buckets);
  if (c->ip6.num_buckets != ~0)
    ipsec_tun_table_init (AF_IP6, 0, c->ip6.num_buckets);

  if (im->output_flow_cache_flag)
    vec_add2 (im->ipsec4_out_spd_hash_tbl, im->ipsec4_out_spd_hash_tbl,
	      im->ipsec4_out_spd_hash_num_buckets);
  if (im->input_flow_cache_flag)
    vec_add2 (im->ipsec4_in_spd_hash_tbl, im->ipsec4_in_spd_hash_tbl,
	      im->ipsec4_in_spd_hash_num_buckets);
  if (c->fp_ip4_out || c->fp_ip4_in)
    pool_alloc_aligned (im->fp_ip4_lookup_hashes_pool, IPSEC_FP_IP4_HASHES_POOL_SIZE,
			CLIB_CACHE_LINE_BYTES);
  if (c->fp_ip6_out || c->fp_ip6_in)
    pool_alloc_aligned (im->fp_ip6_lookup_hashes_pool, IPSEC_FP_IP6_HASHES_POOL_SIZE,
			CLIB_CACHE_LINE_BYTES);
  return 0;
}

/* the SAs protect tunnel interfaces and the policies protect with SAs, so
   they are added before the interfaces, in the main loop */
static clib_error_t *
ipsec_yaml_config_main_loop (vlib_main_t *vm, void *data)
{
  ipsec_config_t *c = data;
  clib_error_t *err;

  if ((err = ipsec_sas_config_apply (c->sas)))
    return clib_error_return (0, "security-associations: %v", err->what);
  if ((err = ipsec_spds_config_apply (vm, c->spds)))
    return clib_error_return (0, "security-policy-databases: %v", err->what);
  return 0;
}

VLIB_YAML_CONFIG (ipsec_yaml_config, "ipsec", .module = "ipsec", .replaces = "ipsec",
		  .fields = ipsec_config_fields, .data_size = sizeof (ipsec_config_t),
		  .handler = ipsec_yaml_config_apply,
		  .main_loop_handler = ipsec_yaml_config_main_loop,
		  .apply_before = (const char *[]) { "interfaces", 0 });

typedef struct
{
  u32 spd;
} ipsec_spd_bind_config_t;

static clib_config_field_t ipsec_spd_bind_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("spd", ipsec_spd_bind_config_t, spd, clib_config_type_uint, .whole = 1));

static clib_error_t *
ipsec_spd_bind_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ipsec_spd_bind_config_t *c = data;
  int rv = ipsec_set_interface_spd (vm, sw_if_index, c->spd, 1 /* is_add */);

  if (rv == VNET_API_ERROR_SYSCALL_ERROR_1)
    return clib_error_return (0, "unknown SPD %u", c->spd);
  if (rv)
    return clib_error_return (0, "failed to bind the SPD: %U", format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (ipsec_spd_bind_config_extension) = {
  .name = "ipsec-spd",
  .module = "ipsec",
  .help = "id of the SPD of the interface",
  .fields = ipsec_spd_bind_config_fields,
  .data_size = sizeof (ipsec_spd_bind_config_t),
  .opaque = ipsec_spd_bind_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

typedef struct
{
  u32 mode;
} ipsec_itf_config_t;

static clib_config_field_t ipsec_itf_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("mode", ipsec_itf_config_t, mode, clib_config_type_enum, .def = "p2p",
		     .choices =
		       (clib_config_choice_t[]) {
			 { "p2p", TUNNEL_MODE_P2P },
			 { "p2mp", TUNNEL_MODE_MP },
			 {},
		       },
		     .help = "point to point or point to multipoint"));

static clib_error_t *
ipsec_itf_config_create (vlib_main_t *vm, char *name, void *data, u32 *sw_if_index)
{
  ipsec_itf_config_t *c = data;
  int rv = ipsec_itf_create (~0, c->mode, sw_if_index);

  if (rv)
    return clib_error_return (0, "failed to create the interface: %U", format_vnet_api_errno, rv);
  return 0;
}

VNET_INTERFACE_CONFIG_TYPE (ipsec_itf_config_type) = {
  .name = "ipsec",
  .module = "ipsec",
  .help = "IPsec interface, protected by the ipsec-protect key",
  .fields = ipsec_itf_config_fields,
  .data_size = sizeof (ipsec_itf_config_t),
  .opaque = ipsec_itf_config_create,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};

typedef struct
{
  u32 sa_out, *sa_in;
  ip_address_t peer;
} ipsec_protect_config_t;

static clib_config_field_t ipsec_protect_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("sa-out", ipsec_protect_config_t, sa_out, clib_config_type_uint, .required = 1,
		     .help = "id of the outbound SA"),
  CLIB_CONFIG_LIST ("sa-in", ipsec_protect_config_t, sa_in, u32, clib_config_type_uint,
		    .required = 1, .help = "ids of the inbound SAs"),
  CLIB_CONFIG_VALUE ("peer", ipsec_protect_config_t, peer, vnet_config_type_ip_address,
		     .help = "peer of a point to multipoint tunnel"));

static clib_error_t *
ipsec_protect_config_apply (vlib_main_t *vm, u32 sw_if_index, void *data)
{
  ipsec_protect_config_t *c = data;
  u32 *sa_ins = vec_dup (c->sa_in);
  int rv;

  rv = ipsec_tun_protect_update (sw_if_index, &c->peer, c->sa_out, sa_ins);
  if (rv)
    {
      vec_free (sa_ins);
      if (rv == VNET_API_ERROR_INVALID_VALUE)
	return clib_error_return (0, "unknown SA");
      return clib_error_return (0, "failed to protect the tunnel: %U", format_vnet_api_errno, rv);
    }
  return 0;
}

VNET_INTERFACE_CONFIG_EXTENSION (ipsec_protect_config_extension) = {
  .name = "ipsec-protect",
  .module = "ipsec",
  .help = "IPsec SAs protecting the tunnel",
  .fields = ipsec_protect_config_fields,
  .data_size = sizeof (ipsec_protect_config_t),
  .opaque = ipsec_protect_config_apply,
  .flags = VNET_INTERFACE_CONFIG_L3_ONLY,
};
