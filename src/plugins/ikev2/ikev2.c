/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#include <vlib/vlib.h>
#include <vlib/unix/plugin.h>
#include <vlib/api/api.h>
#include <vpp/app/version.h>
#include <vnet/vnet.h>
#include <vppinfra/error.h>
#include <vppinfra/bitmap.h>
#include <vppinfra/random.h>
#include <vnet/udp/udp.h>
#include <vnet/ipsec/ipsec.h>
#include <vnet/ipsec/ipsec_tun.h>
#include <vnet/fib/fib_table.h>
#include <plugins/ikev2/ikev2.h>
#include <plugins/ikev2/ikev2_priv.h>
#include <plugins/dns/dns.h>
#include <plugins/ipip/ipip_types.h>
#include <openssl/sha.h>
#include <vnet/ipsec/ipsec_punt.h>

#define IKEV2_LIVENESS_RETRIES 3
#define IKEV2_LIVENESS_PERIOD_CHECK 30
#define IKEV2_SLEEP_INTERVAL	    2.0
#define IKEV2_REQ_TIMEOUT	    1.0
/* seconds to the next attempt of a refused IKE SA rekey */
#define IKEV2_IKE_REKEY_RETRY 10.0
/* the largest IP packet, the space of the message processed by the node */
#define IKEV2_MSG_SPACE 65535

ikev2_main_t ikev2_main;

static int ikev2_delete_tunnel_interface (vnet_main_t *vnm, ikev2_sa_t *sa,
					  ikev2_child_sa_t *child) __clib_warn_unused_result;
static_always_inline int ikev2_encr_is_aead (ikev2_transform_encr_type_t encr_type);
static int ikev2_ts_cmp (ikev2_ts_t *ts1, ikev2_ts_t *ts2);
static void ikev2_send_informational_delete (vlib_main_t *vm, ikev2_sa_t *sa,
					     ikev2_protocol_id_t protocol_id, u32 spi);

typedef struct
{
  ikev2_rekey_t child;
  ikev2_sa_t keys;
  uword child_index;
  u8 additional_child;
} ikev2_peer_rekey_t;

typedef struct
{
  u32 next_index;
  u32 sw_if_index;
} ikev2_trace_t;

static u8 *
format_ikev2_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  ikev2_trace_t *t = va_arg (*args, ikev2_trace_t *);

  s = format (s, "ikev2: sw_if_index %d, next index %d",
	      t->sw_if_index, t->next_index);
  return s;
}

#define IKEV2_GENERATE_SA_INIT_OK_str ""
#define IKEV2_GENERATE_SA_INIT_OK_ERR_NO_DH_STR \
  "no DH group configured for IKE proposals!"
#define IKEV2_GENERATE_SA_INIT_OK_ERR_UNSUPP_STR \
  "DH group not supported!"

typedef enum
{
  IKEV2_GENERATE_SA_INIT_OK,
  IKEV2_GENERATE_SA_INIT_ERR_NO_DH,
  IKEV2_GENERATE_SA_INIT_ERR_UNSUPPORTED_DH,
} ikev2_generate_sa_error_t;

static u8 *
format_ikev2_gen_sa_error (u8 * s, va_list * args)
{
  ikev2_generate_sa_error_t e = va_arg (*args, ikev2_generate_sa_error_t);
  switch (e)
    {
    case IKEV2_GENERATE_SA_INIT_OK:
      break;
    case IKEV2_GENERATE_SA_INIT_ERR_NO_DH:
      s = format (s, IKEV2_GENERATE_SA_INIT_OK_ERR_NO_DH_STR);
      break;
    case IKEV2_GENERATE_SA_INIT_ERR_UNSUPPORTED_DH:
      s = format (s, IKEV2_GENERATE_SA_INIT_OK_ERR_UNSUPP_STR);
      break;
    }
  return s;
}

typedef enum
{
  IKEV2_NEXT_IP4_LOOKUP,
  IKEV2_NEXT_IP4_ERROR_DROP,
  IKEV2_IP4_N_NEXT,
} ikev2_ip4_next_t;

typedef enum
{
  IKEV2_NEXT_IP6_LOOKUP,
  IKEV2_NEXT_IP6_ERROR_DROP,
  IKEV2_IP6_N_NEXT,
} ikev2_ip6_next_t;

#define ikev2_errors(_)                                                                            \
  _ (I, PACKETS, PROCESSED, "packets processed")                                                   \
  _ (I, PACKETS, IKE_SA_INIT_RETRANSMIT, "IKE SA INIT retransmit")                                 \
  _ (E, PACKETS, IKE_SA_INIT_IGNORE, "IKE_SA_INIT ignore (IKE SA already auth)")                   \
  _ (E, PACKETS, IKE_REQ_RETRANSMIT, "IKE request retransmit")                                     \
  _ (E, PACKETS, IKE_REQ_IGNORE, "IKE request ignore (old msgid)")                                 \
  _ (E, PACKETS, IKE_RESP_IGNORE, "IKE response ignore (no such request)")                         \
  _ (E, PACKETS, NOT_IKEV2, "Non IKEv2 packets received")                                          \
  _ (E, PACKETS, BAD_LENGTH, "Bad packet length")                                                  \
  _ (E, PACKETS, MALFORMED_PACKET, "Malformed packet")                                             \
  _ (E, PACKETS, NO_BUFF_SPACE, "No buffer space")                                                 \
  _ (I, PACKETS, KEEPALIVE, "IKE keepalive messages received")                                     \
  _ (I, PACKETS, REKEY_REQ, "IKE rekey requests received")                                         \
  _ (I, PACKETS, INIT_SA_REQ, "IKE EXCHANGE SA requests received")                                 \
  _ (I, PACKETS, IKE_AUTH_REQ, "IKE AUTH SA requests received")                                    \
  _ (I, PACKETS, HANDOFF, "IKE packets handoff")                                                   \
  _ (E, PACKETS, HANDOFF_CONGESTION_DROP, "IKE packets dropped due to handoff congestion")

VLIB_NODE_COUNTERS_ENUM (IKEV2_ERROR, ikev2_errors);

static vlib_node_counters_t ikev2_counters = VLIB_NODE_COUNTERS (ikev2_errors);

typedef u32 ikev2_non_esp_marker;

static u16
ikev2_get_port (ikev2_sa_t *sa)
{
  return ikev2_natt_active (sa) ? IKEV2_PORT_NATT : IKEV2_PORT;
}

static int
ikev2_insert_non_esp_marker (ike_header_t *ike, int len)
{
  memmove ((u8 *) ike + sizeof (ikev2_non_esp_marker), ike, len);
  clib_memset (ike, 0, sizeof (ikev2_non_esp_marker));
  return len + sizeof (ikev2_non_esp_marker);
}

/* The room for a message built in a fresh buffer; the non-ESP marker may
   still be inserted in front of it. */
static u32
ikev2_buffer_room (vlib_main_t *vm)
{
  return vlib_buffer_get_default_data_size (vm) - sizeof (ikev2_non_esp_marker);
}

/* Copies the packet, which may be a chain of buffers, to the message space
   of the node: the IP and UDP headers, then the UDP payload. Returns the
   length of the UDP payload, ~0 when it does not fit. */
static u32
ikev2_linearize (vlib_main_t *vm, vlib_buffer_t *b, void *ip, u32 ip_hdr_sz, udp_header_t *udp)
{
  ikev2_main_t *km = &ikev2_main;
  u8 *data = (u8 *) (udp + 1), *dst;
  u32 n = vlib_buffer_get_tail (b) - data, len = 0;
  u32 max = IKEV2_MSG_SPACE - ip_hdr_sz - sizeof (*udp);

  vec_validate (km->msg, IKEV2_MSG_SPACE - 1);
  clib_memcpy_fast (km->msg, ip, ip_hdr_sz);
  clib_memcpy_fast (km->msg + ip_hdr_sz, udp, sizeof (*udp));
  dst = km->msg + ip_hdr_sz + sizeof (*udp);

  while (1)
    {
      if (len + n > max)
	return ~0;
      clib_memcpy_fast (dst + len, data, n);
      len += n;
      if (!(b->flags & VLIB_BUFFER_NEXT_PRESENT))
	return len;
      b = vlib_get_buffer (vm, b->next_buffer);
      data = vlib_buffer_get_current (b);
      n = b->current_length;
    }
}

/* Writes the packet to the buffer, from its start, in a chain of buffers
   when it does not fit one; IP fragments it on the way out. */
static int
ikev2_buffer_set_data (vlib_main_t *vm, vlib_buffer_t *b, u8 *data, u32 len)
{
  vlib_buffer_t *last = b;

  if (b->flags & VLIB_BUFFER_NEXT_PRESENT)
    {
      vlib_buffer_free_one (vm, b->next_buffer);
      b->flags &= ~VLIB_BUFFER_NEXT_PRESENT;
    }
  b->current_data = 0;
  b->current_length = 0;
  b->total_length_not_including_first_buffer = 0;
  b->flags |= VLIB_BUFFER_TOTAL_LENGTH_VALID;
  return vlib_buffer_chain_append_data_with_alloc (vm, b, &last, data, len) == len;
}

/* UDP over IPv6 always has a checksum, RFC 8200 section 8.1; b is 0 for
   a message linear behind ip */
static void
ikev2_udp6_checksum (vlib_main_t *vm, vlib_buffer_t *b, ip6_header_t *ip, udp_header_t *udp)
{
  int bogus;

  udp->checksum = 0;
  udp->checksum = ip6_tcp_udp_icmp_compute_checksum (vm, b, ip, &bogus);
  if (udp->checksum == 0)
    udp->checksum = 0xffff;
}

static ikev2_sa_transform_t *
ikev2_find_transform_data (ikev2_sa_transform_t * t)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_transform_t *td;

  vec_foreach (td, km->supported_transforms)
  {
    if (td->type != t->type)
      continue;

    if (td->transform_id != t->transform_id)
      continue;

    if (td->type == IKEV2_TRANSFORM_TYPE_ENCR)
      {
	if (td->key_len == 0)
	  {
	    if (vec_len (t->attrs) != 0)
	      continue;
	  }
	else
	  {
	    if (vec_len (t->attrs) != 4 || t->attrs[0] != 0x80 || t->attrs[1] != 14)
	      continue;

	    if (((t->attrs[2] << 8 | t->attrs[3]) / 8) != td->key_len)
	      continue;
	  }
      }
    return td;
  }
  return 0;
}

static ikev2_sa_proposal_t *
ikev2_select_proposal (ikev2_sa_proposal_t * proposals,
		       ikev2_protocol_id_t prot_id)
{
  ikev2_sa_proposal_t *rv = 0;
  ikev2_sa_proposal_t *proposal;
  ikev2_sa_transform_t *transform, *new_t;
  u8 mandatory_bitmap, optional_bitmap;

  if (prot_id == IKEV2_PROTOCOL_IKE)
    {
      mandatory_bitmap = (1 << IKEV2_TRANSFORM_TYPE_ENCR) |
	(1 << IKEV2_TRANSFORM_TYPE_PRF) | (1 << IKEV2_TRANSFORM_TYPE_DH);
      optional_bitmap = mandatory_bitmap | (1 << IKEV2_TRANSFORM_TYPE_INTEG);
    }
  else if (prot_id == IKEV2_PROTOCOL_ESP)
    {
      mandatory_bitmap = (1 << IKEV2_TRANSFORM_TYPE_ENCR) |
	(1 << IKEV2_TRANSFORM_TYPE_ESN);
      optional_bitmap = mandatory_bitmap |
	(1 << IKEV2_TRANSFORM_TYPE_INTEG) | (1 << IKEV2_TRANSFORM_TYPE_DH);
    }
  else if (prot_id == IKEV2_PROTOCOL_AH)
    {
      mandatory_bitmap = (1 << IKEV2_TRANSFORM_TYPE_INTEG) |
	(1 << IKEV2_TRANSFORM_TYPE_ESN);
      optional_bitmap = mandatory_bitmap | (1 << IKEV2_TRANSFORM_TYPE_DH);
    }
  else
    return 0;

  vec_add2 (rv, proposal, 1);

  vec_foreach (proposal, proposals)
  {
    u8 bitmap = 0;
    if (proposal->protocol_id != prot_id)
      continue;

    vec_foreach (transform, proposal->transforms)
    {
      if ((1 << transform->type) & bitmap)
	continue;

      if (ikev2_find_transform_data (transform))
	{
	  bitmap |= 1 << transform->type;
	  vec_add2 (rv->transforms, new_t, 1);
	  clib_memcpy_fast (new_t, transform, sizeof (*new_t));
	  new_t->attrs = vec_dup (transform->attrs);
	}
    }

    if ((bitmap & mandatory_bitmap) == mandatory_bitmap &&
	(bitmap & ~optional_bitmap) == 0)
      {
	rv->proposal_num = proposal->proposal_num;
	rv->protocol_id = proposal->protocol_id;
	RAND_bytes ((u8 *) & rv->spi, sizeof (rv->spi));
	if (rv->protocol_id != IKEV2_PROTOCOL_IKE)
	  rv->spi &= 0xffffffff;
	goto done;
      }
    else
      {
	vec_free (rv->transforms);
      }
  }

  vec_free (rv);
done:
  return rv;
}

ikev2_sa_transform_t *
ikev2_sa_get_td_for_type (ikev2_sa_proposal_t * p,
			  ikev2_transform_type_t type)
{
  ikev2_sa_transform_t *t;

  if (!p)
    return 0;

  vec_foreach (t, p->transforms)
  {
    if (t->type == type)
      return ikev2_find_transform_data (t);
  }
  return 0;
}

ikev2_child_sa_t *
ikev2_sa_get_child (ikev2_sa_t * sa, u32 spi, ikev2_protocol_id_t prot_id,
		    int by_initiator)
{
  ikev2_child_sa_t *c;
  vec_foreach (c, sa->childs)
  {
    ikev2_sa_proposal_t *proposal =
      by_initiator ? &c->i_proposals[0] : &c->r_proposals[0];
    if (proposal && proposal->spi == spi && proposal->protocol_id == prot_id)
      return c;
  }

  return 0;
}

void
ikev2_sa_free_proposal_vector (ikev2_sa_proposal_t ** v)
{
  ikev2_sa_proposal_t *p;
  ikev2_sa_transform_t *t;

  if (!*v)
    return;

  vec_foreach (p, *v)
  {
    vec_foreach (t, p->transforms)
    {
      vec_free (t->attrs);
    }
    vec_free (p->transforms);
  }
  vec_free (*v);
}

static void
ikev2_sa_free_child_sa (ikev2_child_sa_t * c)
{
  ikev2_sa_free_proposal_vector (&c->r_proposals);
  ikev2_sa_free_proposal_vector (&c->i_proposals);
  vec_free (c->sk_ai);
  vec_free (c->sk_ar);
  vec_free (c->sk_ei);
  vec_free (c->sk_er);
  vec_free (c->tsi);
  vec_free (c->tsr);
}

static void
ikev2_sa_free_all_child_sa (ikev2_child_sa_t ** childs)
{
  ikev2_child_sa_t *c;
  vec_foreach (c, *childs) ikev2_sa_free_child_sa (c);

  vec_free (*childs);
}

static void
ikev2_sa_del_child_sa (ikev2_sa_t * sa, ikev2_child_sa_t * child)
{
  ikev2_sa_free_child_sa (child);
  vec_del1 (sa->childs, child - sa->childs);
}

static void
ikev2_sa_free_peer_certs (ikev2_sa_t *sa)
{
  u8 **c;

  vec_foreach (c, sa->peer_certs)
    vec_free (c[0]);
  vec_free (sa->peer_certs);
}

static void
ikev2_sa_rekey_free (ikev2_sa_rekey_t *sr)
{
  vec_free (sr->i_nonce);
  vec_free (sr->r_nonce);
  vec_free (sr->dh_shared_key);
  vec_free (sr->dh_private_key);
  vec_free (sr->i_dh_data);
  vec_free (sr->r_dh_data);
  ikev2_sa_free_proposal_vector (&sr->i_proposals);
  ikev2_sa_free_proposal_vector (&sr->r_proposals);
}

static void
ikev2_vec_zero_free (u8 **v)
{
  if (*v)
    {
      clib_memset (*v, 0, vec_len (*v));
      vec_free (*v);
    }
}

static int
ikev2_has_any_ppk_profile (void)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p;

  pool_foreach (p, km->profiles)
    {
      if (p->ppk.enabled)
	return 1;
    }
  return 0;
}

static int
ikev2_ppk_match (const ikev2_ppk_t *ppk, u8 id_type, const u8 *id)
{
  if (!ppk->enabled || ppk->id_type != id_type)
    return 0;
  if (vec_len (ppk->id) != vec_len (id))
    return 0;
  if (vec_len (id) == 0)
    return 1;
  return !clib_memcmp (ppk->id, id, vec_len (id));
}

static u8 *
ikev2_ppk_derive_key (ikev2_sa_transform_t *tr_prf, u8 *ppk, u8 *sk_prime)
{
  if (!tr_prf || !ppk || !sk_prime || vec_len (sk_prime) == 0)
    return 0;

  u8 *out = ikev2_calc_prfplus (tr_prf, ppk, sk_prime, vec_len (sk_prime));
  if (!out || vec_len (out) < vec_len (sk_prime))
    {
      ikev2_vec_zero_free (&out);
      return 0;
    }
  vec_set_len (out, vec_len (sk_prime));
  return out;
}

static int
ikev2_apply_ppk_keys (ikev2_sa_t *sa, u8 *ppk)
{
  ikev2_sa_transform_t *tr_prf =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);
  if (!tr_prf || !ppk || !sa->sk_d || !sa->sk_pi || !sa->sk_pr)
    return -1;

  u8 *sk_d = ikev2_ppk_derive_key (tr_prf, ppk, sa->sk_d);
  u8 *sk_pi = ikev2_ppk_derive_key (tr_prf, ppk, sa->sk_pi);
  u8 *sk_pr = ikev2_ppk_derive_key (tr_prf, ppk, sa->sk_pr);

  if (!sk_d || !sk_pi || !sk_pr)
    {
      ikev2_vec_zero_free (&sk_d);
      ikev2_vec_zero_free (&sk_pi);
      ikev2_vec_zero_free (&sk_pr);
      return -1;
    }

  ikev2_vec_zero_free (&sa->sk_d);
  ikev2_vec_zero_free (&sa->sk_pi);
  ikev2_vec_zero_free (&sa->sk_pr);
  sa->sk_d = sk_d;
  sa->sk_pi = sk_pi;
  sa->sk_pr = sk_pr;
  return 0;
}

static void
ikev2_sa_free_all_vec (ikev2_sa_t * sa)
{
  vec_free (sa->i_nonce);
  vec_free (sa->r_nonce);

  vec_free (sa->dh_shared_key);
  vec_free (sa->dh_private_key);
  vec_free (sa->i_dh_data);
  vec_free (sa->r_dh_data);

  ikev2_sa_free_proposal_vector (&sa->r_proposals);
  ikev2_sa_free_proposal_vector (&sa->i_proposals);

  ikev2_vec_zero_free (&sa->sk_d);
  ikev2_vec_zero_free (&sa->sk_ai);
  ikev2_vec_zero_free (&sa->sk_ar);
  ikev2_vec_zero_free (&sa->sk_ei);
  ikev2_vec_zero_free (&sa->sk_er);
  ikev2_vec_zero_free (&sa->sk_pi);
  ikev2_vec_zero_free (&sa->sk_pr);

  vec_free (sa->ppk_id);
  ikev2_vec_zero_free (&sa->ppk_secret);
  vec_free (sa->no_ppk_auth);
  ikev2_vec_zero_free (&sa->sk_d_no_ppk);
  ikev2_vec_zero_free (&sa->sk_pi_no_ppk);
  ikev2_vec_zero_free (&sa->sk_pr_no_ppk);

  vec_free (sa->i_id.data);
  vec_free (sa->r_id.data);

  vec_free (sa->i_auth.data);
  if (sa->i_auth.key)
    EVP_PKEY_free (sa->i_auth.key);
  vec_free (sa->r_auth.data);
  if (sa->r_auth.key)
    EVP_PKEY_free (sa->r_auth.key);

  vec_free (sa->del);

  /* free rekey internal fields */
  ikev2_rekey_t *r;
  vec_foreach (r, sa->rekey)
    {
    ikev2_sa_free_proposal_vector (&r->i_proposal);
    ikev2_sa_free_proposal_vector (&r->r_proposal);
    vec_free (r->tsi);
    vec_free (r->tsr);
    }
  vec_free (sa->rekey);

  /* free new_child internal fields */
  vec_foreach (r, sa->new_child)
    {
    ikev2_sa_free_proposal_vector (&r->i_proposal);
    ikev2_sa_free_proposal_vector (&r->r_proposal);
    vec_free (r->tsi);
    vec_free (r->tsr);
    }
  vec_free (sa->new_child);

  /* free sa_rekey internal fields */
  ikev2_sa_rekey_t *sr;
  vec_foreach (sr, sa->sa_rekey)
    ikev2_sa_rekey_free (sr);
  vec_free (sa->sa_rekey);
  vec_foreach (sr, sa->local_sa_rekey)
    ikev2_sa_rekey_free (sr);
  vec_free (sa->local_sa_rekey);

  vec_free (sa->last_sa_init_req_packet_data);
  vec_free (sa->last_sa_init_res_packet_data);

  vec_free (sa->last_res_packet_data);
  vec_free (sa->req_packet_data);
  ikev2_sa_free_peer_certs (sa);

  ikev2_sa_free_all_child_sa (&sa->childs);
}

/* A failed Child keeps its SA IDs so the manager can retry the IKE SA later. */
static int
ikev2_delete_all_childs (ikev2_sa_t *sa)
{
  ikev2_child_sa_t *c;
  int rv = 0;

  vec_foreach (c, sa->childs)
    {
      int child_rv = ikev2_delete_tunnel_interface (vnet_get_main (), sa, c);
      if (child_rv)
	rv = child_rv;
    }
  if (rv)
    sa->state = IKEV2_STATE_DELETED;
  return rv;
}

static void
ikev2_delete_sa (ikev2_sa_t *sa)
{
  ikev2_main_t *km = &ikev2_main;
  u64 spi = ikev2_sa_local_spi (sa);
  uword *p;

  ikev2_sa_free_all_vec (sa);

  p = hash_get (km->sa_by_local_spi, spi);
  if (p)
    {
      hash_unset (km->sa_by_local_spi, spi);
      pool_put (km->sas, sa);
    }
}

/* SPIs are chosen by each side and identify its SAs, also when both ends
   of an IKE SA are in this instance */
static int
ikev2_local_spi_is_free (u64 spi)
{
  ikev2_main_t *km = &ikev2_main;

  return spi && !hash_get (km->sa_by_local_spi, spi) && !hash_get (km->sa_by_ispi, spi);
}

static ikev2_generate_sa_error_t
ikev2_generate_sa_init_data (ikev2_sa_t * sa)
{
  ikev2_sa_transform_t *t = 0, *t2;
  ikev2_main_t *km = &ikev2_main;

  if (sa->dh_group == IKEV2_TRANSFORM_DH_TYPE_NONE)
    return IKEV2_GENERATE_SA_INIT_ERR_NO_DH;

  /* check if received DH group is on our list of supported groups */
  vec_foreach (t2, km->supported_transforms)
  {
    if (t2->type == IKEV2_TRANSFORM_TYPE_DH && sa->dh_group == t2->dh_type)
      {
	t = t2;
	break;
      }
  }

  if (!t)
    {
      sa->dh_group = IKEV2_TRANSFORM_DH_TYPE_NONE;
      return IKEV2_GENERATE_SA_INIT_ERR_UNSUPPORTED_DH;
    }

  if (sa->is_initiator)
    {
      do
	RAND_bytes ((u8 *) &sa->ispi, 8);
      while (!ikev2_local_spi_is_free (sa->ispi));

      /* generate nonce */
      sa->i_nonce = vec_new (u8, IKEV2_NONCE_SIZE);
      RAND_bytes ((u8 *) sa->i_nonce, IKEV2_NONCE_SIZE);
    }
  else
    {
      do
	RAND_bytes ((u8 *) &sa->rspi, 8);
      while (!ikev2_local_spi_is_free (sa->rspi));

      /* generate nonce */
      sa->r_nonce = vec_new (u8, vec_len (sa->i_nonce));
      RAND_bytes ((u8 *) sa->r_nonce, vec_len (sa->i_nonce));
    }

  /* generate dh keys */
  if (ikev2_generate_dh (sa, t) < 0)
    {
      sa->dh_group = IKEV2_TRANSFORM_DH_TYPE_NONE;
      return IKEV2_GENERATE_SA_INIT_ERR_UNSUPPORTED_DH;
    }

  return IKEV2_GENERATE_SA_INIT_OK;
}

static void
ikev2_complete_sa_data (ikev2_sa_t * sa, ikev2_sa_t * sai)
{
  ikev2_sa_transform_t *t = 0, *t2;
  ikev2_main_t *km = &ikev2_main;

  /*move some data to the new SA */
#define _(A) ({void* __tmp__ = (A); (A) = 0; __tmp__;})
  sa->i_nonce = _(sai->i_nonce);
  sa->i_dh_data = _(sai->i_dh_data);
  sa->dh_private_key = _(sai->dh_private_key);
  ip_address_copy (&sa->iaddr, &sai->iaddr);
  ip_address_copy (&sa->raddr, &sai->raddr);
  sa->is_initiator = sai->is_initiator;
  sa->profile_initiated = sai->profile_initiated;
  sa->i_id.type = sai->i_id.type;
  sa->r_id.type = sai->r_id.type;
  sa->profile_index = sai->profile_index;
  sa->sig_hashes_sent = sai->sig_hashes_sent;
  sa->tun_itf = sai->tun_itf;
  sa->is_tun_itf_set = sai->is_tun_itf_set;
  if (sai->natt_state == IKEV2_NATT_DISABLED)
    sa->natt_state = IKEV2_NATT_DISABLED;
  sa->i_id.data = _(sai->i_id.data);
  sa->r_id.data = _(sai->r_id.data);
  sa->i_auth.method = sai->i_auth.method;
  sa->i_auth.hex = sai->i_auth.hex;
  sa->i_auth.data = _(sai->i_auth.data);
  sa->i_auth.key = _(sai->i_auth.key);
  sa->last_sa_init_req_packet_data = _(sai->last_sa_init_req_packet_data);
  sa->last_init_msg_id = sai->last_init_msg_id;
  sa->childs = _(sai->childs);
  sa->udp_encap = sai->udp_encap;
  sa->ipsec_over_udp_port = sai->ipsec_over_udp_port;
  sa->dst_port = sai->dst_port;
  sa->sw_if_index = sai->sw_if_index;
  /* PPK is active only if initiator requested it (sai->use_ppk) AND responder
   * echoed N(USE_PPK) in IKE_SA_INIT response (parsed into sa->use_ppk). */
  u8 responder_use_ppk = sa->use_ppk;
  sa->use_ppk = (responder_use_ppk && sai->use_ppk) ? 1 : 0;
  sa->ppk_mandatory = sai->ppk_mandatory;
  sa->ppk_id_type = sai->ppk_id_type;
  sa->ppk_id = _ (sai->ppk_id);
  sa->ppk_secret = _ (sai->ppk_secret);
#undef _


  if (sa->dh_group == IKEV2_TRANSFORM_DH_TYPE_NONE)
    {
      return;
    }

  /* check if received DH group is on our list of supported groups */
  vec_foreach (t2, km->supported_transforms)
  {
    if (t2->type == IKEV2_TRANSFORM_TYPE_DH && sa->dh_group == t2->dh_type)
      {
	t = t2;
	break;
      }
  }

  if (!t)
    {
      sa->dh_group = IKEV2_TRANSFORM_DH_TYPE_NONE;
      return;
    }


  /* generate dh keys */
  if (ikev2_complete_dh (sa, t) < 0)
    {
      /* DH_compute_key() rejected the peer KE; mark the SA so key
	 derivation stops instead of running on an all-zero secret. */
      sa->dh_group = IKEV2_TRANSFORM_DH_TYPE_NONE;
    }
}

static void
ikev2_calc_keys_internal (ikev2_sa_t *sa, u8 *skeyseed)
{
  u8 *tmp;
  /* calculate SKEYSEED = prf(Ni | Nr, g^ir) */
  u8 *s = 0;
  u16 integ_key_len = 0, salt_len = 0;
  ikev2_sa_transform_t *tr_encr, *tr_prf, *tr_integ;
  tr_encr =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  tr_prf =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);
  tr_integ =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_INTEG);

  if (tr_integ)
    integ_key_len = tr_integ->key_len;

  if (!tr_integ || tr_encr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR)
    salt_len = sizeof (u32);

  vec_append (s, sa->i_nonce);
  vec_append (s, sa->r_nonce);

  /* Calculate S = Ni | Nr | SPIi | SPIr */
  u64 *spi;
  vec_add2 (s, tmp, 2 * sizeof (*spi));
  spi = (u64 *) tmp;
  spi[0] = clib_host_to_net_u64 (sa->ispi);
  spi[1] = clib_host_to_net_u64 (sa->rspi);

  /* calculate PRFplus */
  u8 *keymat;
  int len = tr_prf->key_trunc +	/* SK_d */
    integ_key_len * 2 +		/* SK_ai, SK_ar */
    tr_encr->key_len * 2 +	/* SK_ei, SK_er */
    tr_prf->key_len * 2 +	/* SK_pi, SK_pr */
    salt_len * 2;

  keymat = ikev2_calc_prfplus (tr_prf, skeyseed, s, len);
  vec_free (s);

  int pos = 0;

  /* SK_d */
  sa->sk_d = vec_new (u8, tr_prf->key_trunc);
  clib_memcpy_fast (sa->sk_d, keymat + pos, tr_prf->key_trunc);
  pos += tr_prf->key_trunc;

  if (integ_key_len)
    {
      /* SK_ai */
      sa->sk_ai = vec_new (u8, integ_key_len);
      clib_memcpy_fast (sa->sk_ai, keymat + pos, integ_key_len);
      pos += integ_key_len;

      /* SK_ar */
      sa->sk_ar = vec_new (u8, integ_key_len);
      clib_memcpy_fast (sa->sk_ar, keymat + pos, integ_key_len);
      pos += integ_key_len;
    }

  /* SK_ei */
  sa->sk_ei = vec_new (u8, tr_encr->key_len + salt_len);
  clib_memcpy_fast (sa->sk_ei, keymat + pos, tr_encr->key_len + salt_len);
  pos += tr_encr->key_len + salt_len;

  /* SK_er */
  sa->sk_er = vec_new (u8, tr_encr->key_len + salt_len);
  clib_memcpy_fast (sa->sk_er, keymat + pos, tr_encr->key_len + salt_len);
  pos += tr_encr->key_len + salt_len;

  /* SK_pi */
  sa->sk_pi = vec_new (u8, tr_prf->key_len);
  clib_memcpy_fast (sa->sk_pi, keymat + pos, tr_prf->key_len);
  pos += tr_prf->key_len;

  /* SK_pr */
  sa->sk_pr = vec_new (u8, tr_prf->key_len);
  clib_memcpy_fast (sa->sk_pr, keymat + pos, tr_prf->key_len);
  pos += tr_prf->key_len;

  vec_free (keymat);
  sa->keys_generated = 1;
}

static void
ikev2_calc_keys_rekey (ikev2_sa_t *sa_new, ikev2_sa_t *sa_old)
{
  u8 *s = 0, *skeyseed = 0;
  ikev2_sa_transform_t *tr_prf =
    ikev2_sa_get_td_for_type (sa_old->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);

  vec_append (s, sa_new->dh_shared_key);
  vec_append (s, sa_new->i_nonce);
  vec_append (s, sa_new->r_nonce);
  skeyseed = ikev2_calc_prf (tr_prf, sa_old->sk_d, s);

  ikev2_calc_keys_internal (sa_new, skeyseed);

  vec_free (skeyseed);
  vec_free (s);
}

static void
ikev2_calc_keys (ikev2_sa_t *sa)
{
  u8 *s = 0, *skeyseed = 0;
  ikev2_sa_transform_t *tr_prf =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);

  vec_append (s, sa->i_nonce);
  vec_append (s, sa->r_nonce);
  skeyseed = ikev2_calc_prf (tr_prf, s, sa->dh_shared_key);

  ikev2_calc_keys_internal (sa, skeyseed);

  vec_free (skeyseed);
  vec_free (s);
}

static void
ikev2_calc_child_keys (ikev2_sa_t *sa, ikev2_child_sa_t *child, u8 kex, ikev2_sa_t *exchange)
{
  u8 *s = 0;
  u16 integ_key_len = 0;
  u8 salt_len = 0;
  int is_gmac = 0;

  ikev2_sa_transform_t *tr_prf, *ctr_encr, *ctr_integ;
  tr_prf =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);
  ctr_encr =
    ikev2_sa_get_td_for_type (child->r_proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  ctr_integ =
    ikev2_sa_get_td_for_type (child->r_proposals, IKEV2_TRANSFORM_TYPE_INTEG);

  if (ctr_integ)
    {
      integ_key_len = ctr_integ->key_len;
      is_gmac = ctr_integ->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_128_GMAC ||
		ctr_integ->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_192_GMAC ||
		ctr_integ->integ_type == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_256_GMAC;
    }

  if (!ctr_integ || ctr_encr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR || is_gmac)
    salt_len = sizeof (u32);

  ikev2_sa_t *keys = exchange ? exchange : sa;
  if (kex)
    vec_append (s, keys->dh_shared_key);
  vec_append (s, keys->i_nonce);
  vec_append (s, keys->r_nonce);
  /* calculate PRFplus */
  u8 *keymat;
  int len = (ctr_encr->key_len + salt_len) * 2 + integ_key_len * 2;

  keymat = ikev2_calc_prfplus (tr_prf, sa->sk_d, s, len);

  int pos = 0;

  /* SK_ei */
  child->sk_ei = vec_new (u8, ctr_encr->key_len);
  clib_memcpy_fast (child->sk_ei, keymat + pos, ctr_encr->key_len);
  pos += ctr_encr->key_len;

  if (salt_len)
    {
      clib_memcpy (&child->salt_ei, keymat + pos, salt_len);
      pos += salt_len;
    }

  if (ctr_integ)
    {
      /* SK_ai */
      child->sk_ai = vec_new (u8, ctr_integ->key_len);
      clib_memcpy_fast (child->sk_ai, keymat + pos, ctr_integ->key_len);
      pos += ctr_integ->key_len;
    }

  /* SK_er */
  child->sk_er = vec_new (u8, ctr_encr->key_len);
  clib_memcpy_fast (child->sk_er, keymat + pos, ctr_encr->key_len);
  pos += ctr_encr->key_len;

  if (salt_len)
    {
      clib_memcpy (&child->salt_er, keymat + pos, salt_len);
      pos += salt_len;
    }

  if (ctr_integ)
    {
      /* SK_ar */
      child->sk_ar = vec_new (u8, integ_key_len);
      clib_memcpy_fast (child->sk_ar, keymat + pos, integ_key_len);
      pos += integ_key_len;
    }

  ASSERT (pos == len);

  /* Child storage follows original IKE roles, KEYMAT follows this exchange. */
  if (exchange)
    {
      u8 *key = child->sk_ei;
      child->sk_ei = child->sk_er;
      child->sk_er = key;
      key = child->sk_ai;
      child->sk_ai = child->sk_ar;
      child->sk_ar = key;
      u32 salt = child->salt_ei;
      child->salt_ei = child->salt_er;
      child->salt_er = salt;
    }

  vec_free (keymat);
  vec_free (s);
}

static u8 *
ikev2_compute_nat_sha1 (u64 ispi, u64 rspi, ip_address_t *ia, u16 port)
{
  const u32 max_buf_size =
    sizeof (ispi) + sizeof (rspi) + sizeof (ip6_address_t) + sizeof (u16);
  u8 buf[max_buf_size];
  u8 *res = vec_new (u8, 20);

  clib_memcpy_fast (&buf[0], &ispi, sizeof (ispi));
  clib_memcpy_fast (&buf[8], &rspi, sizeof (rspi));
  clib_memcpy_fast (&buf[8 + 8], ip_addr_bytes (ia), ip_address_size (ia));
  clib_memcpy_fast (&buf[8 + 8 + ip_address_size (ia)], &port, sizeof (port));
  SHA1 (buf, 2 * sizeof (ispi) + sizeof (port) + ip_address_size (ia), res);
  return res;
}

static int
ikev2_parse_ke_payload (const void *p, u32 rlen, ikev2_sa_t * sa,
			u8 ** ke_data)
{
  const ike_ke_payload_header_t *ke = p;
  u16 plen = clib_net_to_host_u16 (ke->length);
  /* The ASSERT is compiled out in release builds. A payload length below
     the header underflows the vec_add() copy length, and one above the
     received data reads past the packet, both from peer input. */
  if (plen < sizeof (*ke) || plen > rlen)
    {
      log_err ("KE: invalid length");
      return 0;
    }

  sa->dh_group = clib_net_to_host_u16 (ke->dh_group);
  vec_reset_length (ke_data[0]);
  vec_add (ke_data[0], ke->payload, plen - sizeof (*ke));
  return 1;
}

static int
ikev2_parse_nonce_payload (const void *p, u32 rlen, const u8 **nonce)
{
  const ike_payload_header_t *ikep = p;
  u16 plen = clib_net_to_host_u16 (ikep->length);
  ASSERT (plen >= sizeof (*ikep) && plen <= rlen);
  int len = plen - sizeof (*ikep);
  if (PREDICT_FALSE (len < 16 || len > 256))
    {
      log_err ("NONCE: bad size");
      return 0;
    }
  *nonce = ikep->payload;
  return len;
}

static int
ikev2_check_payload_length (const ike_payload_header_t * ikep, int rlen,
			    u16 * plen)
{
  if (sizeof (*ikep) > rlen)
    {
      log_err ("payload: packet too small");
      return 0;
    }
  *plen = clib_net_to_host_u16 (ikep->length);
  if (*plen < sizeof (*ikep) || *plen > rlen)
    {
      log_err ("payload: bad size");
      return 0;
    }
  return 1;
}

/* RFC 7296 section 2.5: a payload that is not critical is skipped, which is
   normal for ones like CERTREQ or CP */
static void
ikev2_log_unknown_payload (ike_payload_header_t *ikep, u8 payload)
{
  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
    log_err ("Unknown payload! type=%d", payload);
  else
    log_debug ("Unknown payload skipped, type=%d", payload);
}

static int
ikev2_process_sa_init_req (vlib_main_t *vm, ikev2_sa_t *sa, ike_header_t *ike,
			   udp_header_t *udp, u32 len, u32 sw_if_index)
{
  int p = 0;
  u8 payload = ike->nextpayload;
  ike_payload_header_t *ikep;
  u16 plen;

  if (ip_addr_version (&sa->iaddr) == AF_IP4)
    log_debug ("ispi %lx rspi %lx IKE_INIT request received from %U",
	       clib_net_to_host_u64 (ike->ispi), clib_net_to_host_u64 (ike->rspi),
	       format_ip4_address, &ip_addr_v4 (&sa->iaddr));
  else
    log_debug ("ispi %lx rspi %lx IKE_INIT request received from %U",
	       clib_net_to_host_u64 (ike->ispi), clib_net_to_host_u64 (ike->rspi),
	       format_ip6_address, &ip_addr_v6 (&sa->iaddr));

  sa->ispi = clib_net_to_host_u64 (ike->ispi);
  sa->sw_if_index = sw_if_index;

  /* store whole IKE payload - needed for PSK auth */
  vec_reset_length (sa->last_sa_init_req_packet_data);
  vec_add (sa->last_sa_init_req_packet_data, ike, len);

  if (len < sizeof (*ike))
    {
      log_err ("IKE_INIT request too small");
      return 0;
    }

  len -= sizeof (*ike);
  while (p < len && payload != IKEV2_PAYLOAD_NONE)
    {
      ikep = (ike_payload_header_t *) & ike->payload[p];
      int current_length = len - p;
      if (!ikev2_check_payload_length (ikep, current_length, &plen))
	return 0;

      if (payload == IKEV2_PAYLOAD_SA)
	{
	  ikev2_sa_free_proposal_vector (&sa->i_proposals);
	  sa->i_proposals = ikev2_parse_sa_payload (ikep, current_length);
	}
      else if (payload == IKEV2_PAYLOAD_KE)
	{
	  if (!ikev2_parse_ke_payload (ikep, current_length, sa,
				       &sa->i_dh_data))
	    return 0;
	}
      else if (payload == IKEV2_PAYLOAD_NONCE)
	{
	  const u8 *nonce;
	  int nonce_len;
	  vec_reset_length (sa->i_nonce);
	  if ((nonce_len = ikev2_parse_nonce_payload (ikep, current_length,
						      &nonce)) <= 0)
	    return 0;
	  vec_add (sa->i_nonce, nonce, nonce_len);
	}
      else if (payload == IKEV2_PAYLOAD_NOTIFY)
	{
	  ikev2_notify_t *n =
	    ikev2_parse_notify_payload (ikep, current_length);
	  if (!n)
	    return 0;
	  if (n->msg_type == IKEV2_NOTIFY_MSG_NAT_DETECTION_SOURCE_IP)
	    {
	      u8 *src_sha = ikev2_compute_nat_sha1 (ike->ispi, 0, &sa->iaddr,
						    udp->src_port);
	      if (clib_memcmp (src_sha, n->data, vec_len (src_sha)))
		{
		  if (sa->natt_state == IKEV2_NATT_ENABLED)
		    sa->natt_state = IKEV2_NATT_ACTIVE;
		  log_debug ("ispi %lx initiator behind NAT", sa->ispi);
		}
	      vec_free (src_sha);
	    }
	  else if (n->msg_type ==
		   IKEV2_NOTIFY_MSG_NAT_DETECTION_DESTINATION_IP)
	    {
	      u8 *dst_sha = ikev2_compute_nat_sha1 (ike->ispi, 0, &sa->raddr,
						    udp->dst_port);
	      if (clib_memcmp (dst_sha, n->data, vec_len (dst_sha)))
		{
		  if (sa->natt_state == IKEV2_NATT_ENABLED)
		    sa->natt_state = IKEV2_NATT_ACTIVE;
		  log_debug ("ispi %lx responder (self) behind NAT", sa->ispi);
		}
	      vec_free (dst_sha);
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_SIGNATURE_HASH_ALGORITHMS &&
		   !ikev2_parse_sig_hashes (n->data, &sa->peer_sig_hashes))
	    {
	      log_err ("ispi %lx malformed SIGNATURE_HASH_ALGORITHMS", sa->ispi);
	      ikev2_notify_free (&n);
	      return 0;
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_USE_PPK)
	    {
	      if (vec_len (n->data) == 0 && ikev2_has_any_ppk_profile ())
		sa->use_ppk = 1;
	    }
	  ikev2_notify_free (&n);
	}
      else if (payload == IKEV2_PAYLOAD_VENDOR)
	{
	  ikev2_parse_vendor_payload (ikep);
	}
      else
	{
	  ikev2_log_unknown_payload (ikep, payload);
	  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
	    {
	      sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	      log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	      sa->unsupported_cp = payload;
	      return 0;
	    }
	}

      payload = ikep->nextpayload;
      p += plen;
    }

  sa->state = IKEV2_STATE_SA_INIT;
  log_debug ("ispi %lx SA state changed to SA_INIT", sa->ispi);
  return 1;
}

static void
ikev2_process_sa_init_resp (vlib_main_t * vm,
			    ikev2_sa_t * sa, ike_header_t * ike,
			    udp_header_t * udp, u32 len)
{
  int p = 0;
  u8 payload = ike->nextpayload;
  ike_payload_header_t *ikep;
  u16 plen;

  sa->ispi = clib_net_to_host_u64 (ike->ispi);
  sa->rspi = clib_net_to_host_u64 (ike->rspi);

  if (ip_addr_version (&sa->raddr) == AF_IP4)
    log_debug ("ispi %lx rspi %lx IKE_INIT response received from %U", sa->ispi, sa->rspi,
	       format_ip4_address, &ip_addr_v4 (&sa->raddr));
  else
    log_debug ("ispi %lx rspi %lx IKE_INIT response received from %U", sa->ispi, sa->rspi,
	       format_ip6_address, &ip_addr_v6 (&sa->raddr));

  /* store whole IKE payload - needed for PSK auth */
  vec_reset_length (sa->last_sa_init_res_packet_data);
  vec_add (sa->last_sa_init_res_packet_data, ike, len);

  if (sizeof (*ike) > len)
    {
      log_err ("IKE_INIT response too small");
      return;
    }

  len -= sizeof (*ike);
  while (p < len && payload != IKEV2_PAYLOAD_NONE)
    {
      int current_length = len - p;
      ikep = (ike_payload_header_t *) & ike->payload[p];
      if (!ikev2_check_payload_length (ikep, current_length, &plen))
	return;

      if (payload == IKEV2_PAYLOAD_SA)
	{
	  ikev2_sa_free_proposal_vector (&sa->r_proposals);
	  sa->r_proposals = ikev2_parse_sa_payload (ikep, current_length);
	  if (sa->r_proposals)
	    {
	      sa->state = IKEV2_STATE_SA_INIT;
	      log_debug ("ispi %lx SA state changed to SA_INIT", sa->ispi);
	      ike->msgid =
		clib_host_to_net_u32 (clib_net_to_host_u32 (ike->msgid) + 1);
	    }
	}
      else if (payload == IKEV2_PAYLOAD_KE)
	{
	  if (!ikev2_parse_ke_payload (ikep, current_length, sa,
				       &sa->r_dh_data))
	    return;
	}
      else if (payload == IKEV2_PAYLOAD_NONCE)
	{
	  const u8 *nonce;
	  int nonce_len;
	  vec_reset_length (sa->r_nonce);
	  if ((nonce_len = ikev2_parse_nonce_payload (ikep, current_length,
						      &nonce)) <= 0)
	    return;
	  vec_add (sa->r_nonce, nonce, nonce_len);
	}
      else if (payload == IKEV2_PAYLOAD_NOTIFY)
	{
	  ikev2_notify_t *n =
	    ikev2_parse_notify_payload (ikep, current_length);
	  if (!n)
	    return;
	  if (n->msg_type == IKEV2_NOTIFY_MSG_NAT_DETECTION_SOURCE_IP)
	    {
	      u8 *src_sha = ikev2_compute_nat_sha1 (ike->ispi, ike->rspi,
						    &sa->raddr,
						    udp->src_port);
	      if (clib_memcmp (src_sha, n->data, vec_len (src_sha)))
		{
		  log_debug ("ispi %lx responder behind NAT, unsupported", sa->ispi);
		}
	      vec_free (src_sha);
	    }
	  else if (n->msg_type ==
		   IKEV2_NOTIFY_MSG_NAT_DETECTION_DESTINATION_IP)
	    {
	      u8 *dst_sha = ikev2_compute_nat_sha1 (ike->ispi, ike->rspi,
						    &sa->iaddr,
						    udp->dst_port);
	      if (clib_memcmp (dst_sha, n->data, vec_len (dst_sha)))
		{
		  if (sa->natt_state == IKEV2_NATT_ENABLED)
		    sa->natt_state = IKEV2_NATT_ACTIVE;
		  log_debug ("ispi %lx initiator (self) behind NAT", sa->ispi);
		}
	      vec_free (dst_sha);
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_SIGNATURE_HASH_ALGORITHMS &&
		   !ikev2_parse_sig_hashes (n->data, &sa->peer_sig_hashes))
	    {
	      log_err ("ispi %lx malformed SIGNATURE_HASH_ALGORITHMS", sa->ispi);
	      ikev2_notify_free (&n);
	      sa->state = IKEV2_STATE_UNKNOWN;
	      return;
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_USE_PPK)
	    {
	      if (vec_len (n->data) == 0)
		sa->use_ppk = 1;
	    }
	  ikev2_notify_free (&n);
	}
      else if (payload == IKEV2_PAYLOAD_VENDOR)
	{
	  ikev2_parse_vendor_payload (ikep);
	}
      else
	{
	  ikev2_log_unknown_payload (ikep, payload);
	  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
	    {
	      sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	      log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	      sa->unsupported_cp = payload;
	      return;
	    }
	}

      payload = ikep->nextpayload;
      p += plen;
    }
}

static u8 *
ikev2_decrypt_sk_payload (ikev2_sa_t * sa, ike_header_t * ike,
			  u8 * payload, u32 rlen, u32 * out_len)
{
  int p = 0;
  u8 last_payload = 0, *hmac = 0, *plaintext = 0;
  ike_payload_header_t *ikep = 0;
  u16 plen = 0;
  u32 dlen = 0;
  ikev2_sa_transform_t *tr_integ;
  ikev2_sa_transform_t *tr_encr;
  tr_integ =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_INTEG);
  tr_encr =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  int is_aead = ikev2_encr_is_aead (tr_encr->encr_type);

  if (((!sa->sk_ar || !sa->sk_ai) && !is_aead) || (!sa->sk_ei || !sa->sk_er))
    return 0;

  if (rlen <= sizeof (*ike))
    return 0;

  int len = rlen - sizeof (*ike);
  while (p < len &&
	 *payload != IKEV2_PAYLOAD_NONE && last_payload != IKEV2_PAYLOAD_SK)
    {
      ikep = (ike_payload_header_t *) & ike->payload[p];
      int current_length = len - p;
      if (!ikev2_check_payload_length (ikep, current_length, &plen))
	return 0;

      if (*payload == IKEV2_PAYLOAD_SK)
	{
	  last_payload = *payload;
	}
      else
	{
	  ikev2_log_unknown_payload (ikep, *payload);
	  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
	    {
	      sa->unsupported_cp = *payload;
	      return 0;
	    }
	}

      *payload = ikep->nextpayload;
      p += plen;
    }

  if (last_payload != IKEV2_PAYLOAD_SK)
    {
      log_err ("Last payload must be SK");
      return 0;
    }

  if (is_aead)
    {
      if (plen < sizeof (*ikep) + IKEV2_GCM_ICV_SIZE)
	return 0;

      plen -= sizeof (*ikep) + IKEV2_GCM_ICV_SIZE;
      u8 *aad = (u8 *) ike;
      u32 aad_len = ikep->payload - aad;
      u8 *tag = ikep->payload + plen;

      int rc = ikev2_decrypt_aead_data (sa, tr_encr, ikep->payload, plen, aad, aad_len, tag, &dlen);
      if (rc)
	{
	  *out_len = dlen;
	  plaintext = ikep->payload + IKEV2_GCM_IV_SIZE;
	}
    }
  else
    {
      if (rlen < tr_integ->key_trunc)
	return 0;

      if (plen < sizeof (*ikep) + tr_integ->key_trunc)
	return 0;

      plen = plen - sizeof (*ikep) - tr_integ->key_trunc;

      hmac = ikev2_calc_integr (tr_integ, sa->is_initiator ? sa->sk_ar : sa->sk_ai, (u8 *) ike,
				rlen - tr_integ->key_trunc);

      int mismatch = CRYPTO_memcmp (hmac, &ikep->payload[plen], tr_integ->key_trunc);
      vec_free (hmac);
      if (mismatch)
	{
	  log_err ("message integrity check failed");
	  return 0;
	}

      int rc = ikev2_decrypt_data (sa, tr_encr, ikep->payload, plen, &dlen);
      if (rc)
	{
	  *out_len = dlen;
	  plaintext = ikep->payload + tr_encr->block_size;
	}
    }

  return plaintext;
}

static int
ikev2_is_id_equal (const ikev2_id_t *i1, const ikev2_id_t *i2)
{
  if (i1->type != i2->type)
    return 0;

  if (vec_len (i1->data) != vec_len (i2->data))
    return 0;

  if (clib_memcmp (i1->data, i2->data, vec_len (i1->data)))
    return 0;

  return 1;
}

static fib_protocol_t
ikev2_sa_fib_proto (const ikev2_sa_t *sa)
{
  return ip_addr_version (&sa->iaddr) == AF_IP4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
}

/* the FIB of the peer of the SA, the one of the interface it is reached on */
static u32
ikev2_sa_fib_index (const ikev2_sa_t *sa)
{
  if (sa->sw_if_index == ~0)
    return 0;
  return fib_table_get_index_for_sw_if_index (ikev2_sa_fib_proto (sa), sa->sw_if_index);
}

static void
ikev2_initial_contact_cleanup_internal (ikev2_sa_t *sa)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *tmp;
  u32 i, *delete = 0;

  /* find old IKE SAs with the same authenticated identity, which identifies
     a peer in the table it is reached in */
  pool_foreach (tmp, km->sas)
    {
      if (!ikev2_is_id_equal (&tmp->i_id, &sa->i_id) || !ikev2_is_id_equal (&tmp->r_id, &sa->r_id))
	continue;

      if (ikev2_sa_fib_index (tmp) != ikev2_sa_fib_index (sa))
	continue;

      if (sa->rspi != tmp->rspi)
	vec_add1 (delete, tmp - km->sas);
    }

  for (i = 0; i < vec_len (delete); i++)
    {
      tmp = pool_elt_at_index (km->sas, delete[i]);
      if (!ikev2_delete_all_childs (tmp))
	ikev2_delete_sa (tmp);
    }

  vec_free (delete);
  sa->initial_contact = 0;
}

static void
ikev2_initial_contact_cleanup (ikev2_sa_t *sa)
{
  if (!sa->initial_contact)
    return;

  ikev2_initial_contact_cleanup_internal (sa);
  sa->initial_contact = 0;
}

static int
ikev2_parse_id_payload (const void *p, u16 rlen, ikev2_id_t * sa_id)
{
  const ike_id_payload_header_t *id = p;
  u16 plen = clib_net_to_host_u16 (id->length);
  if (plen < sizeof (*id) || plen > rlen)
    return 0;

  sa_id->type = id->id_type;
  vec_reset_length (sa_id->data);
  vec_add (sa_id->data, id->payload, plen - sizeof (*id));

  return 1;
}

static_always_inline int
ikev2_auth_method_is_signature (ikev2_auth_method_t method)
{
  return method == IKEV2_AUTH_METHOD_RSA_SIG || method == IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE;
}

/* RFC 7427 section 3: the Digital Signature method may be used only after
 * both ends sent SIGNATURE_HASH_ALGORITHMS */
static_always_inline int
ikev2_sa_sig_hashes_exchanged (ikev2_sa_t *sa)
{
  return sa->sig_hashes_sent && sa->peer_sig_hashes;
}

static int
ikev2_parse_auth_payload (const void *p, u32 rlen, ikev2_auth_t * a)
{
  const ike_auth_payload_header_t *ah = p;
  u16 plen = clib_net_to_host_u16 (ah->length);
  if (plen < sizeof (*ah) || plen > rlen)
    return 0;

  a->method = ah->auth_method;
  vec_reset_length (a->data);
  vec_add (a->data, ah->payload, plen - sizeof (*ah));
  return 1;
}

/*
 * A child SA without IPSEC_SA_FLAG_IS_TUNNEL on a protected tunnel interface
 * puts ESP after the outer IP header of the tunnel. On an ipip interface (the
 * default when the profile has no tunnel interface) the ESP payload is IP,
 * which is tunnel mode on the wire. On another interface, e.g. GRE, the ESP
 * payload is the tunnel encapsulation, which is transport mode: it is
 * negotiated with N(USE_TRANSPORT_MODE) (RFC 7296 section 1.3.1), and the
 * child SA gets IPSEC_SA_FLAG_IS_TUNNEL when the negotiation does not select
 * it. NAT traversal cannot negotiate transport mode until RFC 7296 section
 * 2.23.1 Traffic Selector address substitution is implemented.
 */
static int
ikev2_non_ipip_tunnel (ikev2_sa_t *sa)
{
  ikev2_main_t *km = &ikev2_main;

  if (!sa->is_tun_itf_set || ~0 == sa->tun_itf)
    return 0;
  return !km->ipip_sw_if_index_is_tunnel_fn_ptr (sa->tun_itf);
}

static int
ikev2_transport_mode_capable (ikev2_sa_t *sa)
{
  return !sa->udp_encap && !ikev2_natt_active (sa) && ikev2_non_ipip_tunnel (sa);
}

static int
ikev2_process_auth_req (vlib_main_t * vm, ikev2_sa_t * sa,
			ike_header_t * ike, u32 len)
{
  int p = 0;
  ikev2_child_sa_t *first_child_sa;
  u8 payload = ike->nextpayload;
  u8 *plaintext = 0;
  ike_payload_header_t *ikep;
  u16 plen;
  u32 dlen = 0;

  if (ip_addr_version (&sa->raddr) == AF_IP4)
    log_debug ("ispi %lx rspi %lx EXCHANGE_IKE_AUTH received from %U",
	       clib_host_to_net_u64 (ike->ispi), clib_host_to_net_u64 (ike->rspi),
	       format_ip4_address,
	       sa->is_initiator ? &ip_addr_v4 (&sa->raddr) : &ip_addr_v4 (&sa->iaddr));
  else
    log_debug ("ispi %lx rspi %lx EXCHANGE_IKE_AUTH received from %U",
	       clib_host_to_net_u64 (ike->ispi), clib_host_to_net_u64 (ike->rspi),
	       format_ip6_address,
	       sa->is_initiator ? &ip_addr_v6 (&sa->raddr) : &ip_addr_v6 (&sa->iaddr));

  if (!sa->sk_d)
    ikev2_calc_keys (sa);

  plaintext = ikev2_decrypt_sk_payload (sa, ike, &payload, len, &dlen);

  if (!plaintext)
    {
      if (sa->unsupported_cp)
	{
	sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	return 0;
	}
      goto malformed;
    }

  ikev2_sa_free_peer_certs (sa);
  sa->ppk_id_received = 0;
  sa->peer_auth_failed = 0;
  vec_free (sa->no_ppk_auth);

  /* select or create 1st child SA */
  if (sa->is_initiator)
    {
      first_child_sa = &sa->childs[0];
    }
  else
    {
      ikev2_sa_free_all_child_sa (&sa->childs);
      vec_add2 (sa->childs, first_child_sa, 1);
    }
  first_child_sa->use_transport_mode = 0;

  /* process encrypted payload */
  while (p < dlen && payload != IKEV2_PAYLOAD_NONE)
    {
      ikep = (ike_payload_header_t *) & plaintext[p];
      int current_length = dlen - p;
      if (!ikev2_check_payload_length (ikep, current_length, &plen))
	goto malformed;

      if (payload == IKEV2_PAYLOAD_SA)	/* 33 */
	{
	  if (sa->is_initiator)
	    {
	      ikev2_sa_free_proposal_vector (&first_child_sa->r_proposals);
	      first_child_sa->r_proposals = ikev2_parse_sa_payload (ikep,
								    current_length);
	    }
	  else
	    {
	      ikev2_sa_free_proposal_vector (&first_child_sa->i_proposals);
	      first_child_sa->i_proposals = ikev2_parse_sa_payload (ikep,
								    current_length);
	    }
	}
      else if (payload == IKEV2_PAYLOAD_IDI)	/* 35 */
	{
	  if (!ikev2_parse_id_payload (ikep, current_length, &sa->i_id))
	    goto malformed;
	}
      else if (payload == IKEV2_PAYLOAD_IDR)	/* 36 */
	{
	  if (!ikev2_parse_id_payload (ikep, current_length, &sa->r_id))
	    goto malformed;
	}
      else if (payload == IKEV2_PAYLOAD_CERT) /* 37 */
	{
	  ike_cert_payload_header_t *cp = (ike_cert_payload_header_t *) ikep;
	  u8 *der = 0;

	  if (plen < sizeof (*cp))
	    goto malformed;

	  /* other encodings are not used to verify the peer */
	  if (cp->encoding == IKEV2_CERT_ENCODING_X509_SIGNATURE)
	    {
	      vec_add (der, cp->payload, plen - sizeof (*cp));
	      vec_add1 (sa->peer_certs, der);
	    }
	}
      else if (payload == IKEV2_PAYLOAD_AUTH)	/* 39 */
	{
	  if (sa->is_initiator)
	    {
	      if (!ikev2_parse_auth_payload (ikep, current_length,
					     &sa->r_auth))
		goto malformed;
	    }
	  else
	    {
	      if (!ikev2_parse_auth_payload (ikep, current_length,
					     &sa->i_auth))
		goto malformed;
	    }
	}
      else if (payload == IKEV2_PAYLOAD_NOTIFY)	/* 41 */
	{
	  ikev2_notify_t *n =
	    ikev2_parse_notify_payload (ikep, current_length);
	  if (!n)
	    goto malformed;
	  if (n->msg_type == IKEV2_NOTIFY_MSG_INITIAL_CONTACT)
	    {
	      sa->initial_contact = 1;
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_USE_TRANSPORT_MODE)
	    {
	      first_child_sa->use_transport_mode = 1;
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_AUTHENTICATION_FAILED)
	    {
	      sa->peer_auth_failed = 1;
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_PPK_IDENTITY)
	    {
	      if (sa->is_initiator)
		{
		  /* RFC 8784 §3: responder echoes empty N(PPK_IDENTITY) */
		  if (vec_len (n->data) != 0)
		    {
		      log_err ("ispi %lx non-empty PPK_IDENTITY in responder IKE_AUTH", sa->ispi);
		      ikev2_notify_free (&n);
		      goto malformed;
		    }
		  sa->ppk_id_received = 1;
		}
	      else
		{
		  /* RFC 8784 §5: 1-byte PPK_ID_Type + PPK_ID octets */
		  if (vec_len (n->data) < 2)
		    {
		      log_err ("ispi %lx malformed PPK_IDENTITY payload", sa->ispi);
		      ikev2_notify_free (&n);
		      goto malformed;
		    }
		  sa->ppk_id_type = n->data[0];
		  vec_free (sa->ppk_id);
		  vec_add (sa->ppk_id, n->data + 1, vec_len (n->data) - 1);
		  sa->ppk_id_received = 1;
		}
	    }
	  else if (n->msg_type == IKEV2_NOTIFY_MSG_NO_PPK_AUTH)
	    {
	      if (!sa->is_initiator && vec_len (n->data) > 0)
		{
		  vec_free (sa->no_ppk_auth);
		  sa->no_ppk_auth = vec_dup (n->data);
		}
	    }
	  ikev2_notify_free (&n);
	}
      else if (payload == IKEV2_PAYLOAD_VENDOR)	/* 43 */
	{
	  ikev2_parse_vendor_payload (ikep);
	}
      else if (payload == IKEV2_PAYLOAD_TSI)	/* 44 */
	{
	  vec_free (first_child_sa->tsi);
	  first_child_sa->tsi = ikev2_parse_ts_payload (ikep, current_length);
	}
      else if (payload == IKEV2_PAYLOAD_TSR)	/* 45 */
	{
	  vec_free (first_child_sa->tsr);
	  first_child_sa->tsr = ikev2_parse_ts_payload (ikep, current_length);
	}
      else
	{
	  ikev2_log_unknown_payload (ikep, payload);

	  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
	    {
	      sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	      log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	      sa->unsupported_cp = payload;
	      return 0;
	    }
	}

      payload = ikep->nextpayload;
      p += plen;
    }

  if (sa->is_initiator && first_child_sa->r_proposals && !first_child_sa->use_transport_mode &&
      ikev2_transport_mode_capable (sa))
    log_debug ("ispi %lx USE_TRANSPORT_MODE declined, tunnel mode child SA", sa->ispi);

  return 1;

malformed:
  sa->state = IKEV2_STATE_DELETED;
  log_debug ("ispi %lx SA state changed to DELETED: malformed IKE_AUTH", sa->ispi);
  return 0;
}

static int
ikev2_process_informational_req (vlib_main_t * vm,
				 ikev2_sa_t * sa, ike_header_t * ike, u32 len)
{
  int p = 0;
  u8 payload = ike->nextpayload;
  u8 *plaintext = 0;
  ike_payload_header_t *ikep;
  u32 dlen = 0;
  ikev2_notify_t *n = 0;

  if (ip_addr_version (&sa->iaddr) == AF_IP4)
    log_debug ("ispi %lx rspi %lx INFORMATIONAL received from %U", clib_host_to_net_u64 (ike->ispi),
	       clib_host_to_net_u64 (ike->rspi), format_ip4_address, &ip_addr_v4 (&sa->iaddr));
  else
    log_debug ("ispi %lx rspi %lx INFORMATIONAL received from %U", clib_host_to_net_u64 (ike->ispi),
	       clib_host_to_net_u64 (ike->rspi), format_ip6_address, &ip_addr_v6 (&sa->iaddr));

  plaintext = ikev2_decrypt_sk_payload (sa, ike, &payload, len, &dlen);

  if (!plaintext)
    return 0;

  /* process encrypted payload */
  p = 0;
  while (p < dlen && payload != IKEV2_PAYLOAD_NONE)
    {
      u32 current_length = dlen - p;
      if (p + sizeof (*ikep) > dlen)
	return 0;

      ikep = (ike_payload_header_t *) & plaintext[p];
      u16 plen = clib_net_to_host_u16 (ikep->length);

      if (plen < sizeof (*ikep) || plen > current_length)
	return 0;

      if (payload == IKEV2_PAYLOAD_NOTIFY)	/* 41 */
	{
	  n = ikev2_parse_notify_payload (ikep, current_length);
	  if (!n)
	    return 0;
	  if (n->msg_type == IKEV2_NOTIFY_MSG_AUTHENTICATION_FAILED)
	    sa->state = IKEV2_STATE_AUTH_FAILED;
	  log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
	  ikev2_notify_free (&n);
	}
      else if (payload == IKEV2_PAYLOAD_DELETE)	/* 42 */
	{
	  sa->del = ikev2_parse_delete_payload (ikep, current_length);
	}
      else if (payload == IKEV2_PAYLOAD_VENDOR)	/* 43 */
	{
	  ikev2_parse_vendor_payload (ikep);
	}
      else
	{
	  ikev2_log_unknown_payload (ikep, payload);
	  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
	    {
	      sa->unsupported_cp = payload;
	      return 0;
	    }
	}
      payload = ikep->nextpayload;
      p += plen;
    }
  return 1;
}

static int
ikev2_process_create_child_sa_rekey (ikev2_sa_t *sa, ikev2_sa_t *sar, ikev2_rekey_t *rekey,
				     ikev2_sa_proposal_t *proposal, ikev2_ts_t *tsi,
				     ikev2_ts_t *tsr, const u8 *nonce, int nonce_len)
{
  ikev2_sa_transform_t *tr;

  rekey->i_proposal = 0;
  rekey->r_proposal = ikev2_select_proposal (proposal, IKEV2_PROTOCOL_ESP);
  if (!rekey->r_proposal)
    {
      rekey->notify_type = IKEV2_NOTIFY_MSG_NO_PROPOSAL_CHOSEN;
      return 0;
    }

  if (sar->dh_group)
    {
      tr = ikev2_sa_get_td_for_type (rekey->r_proposal, IKEV2_TRANSFORM_TYPE_DH);

      if (!tr || tr->dh_type != sar->dh_group)
	{
	  rekey->notify_type = IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD;
	  ikev2_sa_free_proposal_vector (&rekey->r_proposal);
	  return 0;
	}

      vec_free (sa->dh_shared_key);
      vec_free (sa->dh_private_key);
      vec_free (sa->i_dh_data);
      vec_free (sa->r_dh_data);

      sa->dh_group = sar->dh_group;
      sa->i_dh_data = sar->i_dh_data;
      sar->i_dh_data = 0;

      if (ikev2_generate_dh (sa, tr) < 0)
	{
	  rekey->notify_type = IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD;
	  ikev2_sa_free_proposal_vector (&rekey->r_proposal);
	  return 0;
	}
      rekey->kex = 1;
    }

  vec_reset_length (sa->i_nonce);
  vec_add (sa->i_nonce, nonce, nonce_len);

  vec_validate (sa->r_nonce, nonce_len - 1);
  RAND_bytes ((u8 *) sa->r_nonce, nonce_len);

  rekey->i_proposal = proposal;
  rekey->tsi = tsi;
  rekey->tsr = tsr;

  return 1;
}

static void
ikev2_complete_sa_rekey (ikev2_sa_t *sa_new, ikev2_sa_t *sa_old, ikev2_sa_rekey_t *sa_rekey,
			 u8 is_initiator)
{
  sa_new->del = 0;
  sa_new->rekey = 0;
  sa_new->new_child = 0;
  sa_new->sa_rekey = 0;
  sa_new->local_sa_rekey = 0;
  sa_new->ike_rekey_time = 0;
  sa_new->peer_certs = 0;
  sa_new->last_sa_init_req_packet_data = 0;
  sa_new->last_sa_init_res_packet_data = 0;
  sa_new->last_msg_id = ~0;
  sa_new->last_res_packet_data = 0;
  sa_new->req_packet_data = 0;
  sa_new->req_n_sent = 0;
  sa_new->old_child_delete_pending = 0;
  sa_new->last_init_msg_id = 0;
  sa_new->ppk_id = 0;
  sa_new->ppk_secret = 0;
  sa_new->no_ppk_auth = 0;
  sa_new->sk_d_no_ppk = 0;
  sa_new->sk_pi_no_ppk = 0;
  sa_new->sk_pr_no_ppk = 0;
  clib_memset (&sa_new->stats, 0, sizeof (sa_new->stats));

  sa_new->ispi = sa_rekey->ispi;
  sa_new->rspi = sa_rekey->rspi;
  sa_new->i_nonce = sa_rekey->i_nonce;
  sa_new->r_nonce = sa_rekey->r_nonce;
  sa_new->dh_group = sa_rekey->dh_group;
  sa_new->dh_shared_key = sa_rekey->dh_shared_key;
  sa_new->dh_private_key = sa_rekey->dh_private_key;
  sa_new->i_dh_data = sa_rekey->i_dh_data;
  sa_new->r_dh_data = sa_rekey->r_dh_data;
  sa_new->i_proposals = sa_rekey->i_proposals;
  sa_new->r_proposals = sa_rekey->r_proposals;

  sa_new->sk_d = 0;
  sa_new->sk_ai = 0;
  sa_new->sk_ar = 0;
  sa_new->sk_ei = 0;
  sa_new->sk_er = 0;
  sa_new->sk_pi = 0;
  sa_new->sk_pr = 0;
  ikev2_calc_keys_rekey (sa_new, sa_old);

  sa_new->i_auth.data = vec_dup (sa_old->i_auth.data);
  sa_new->i_auth.key = sa_old->i_auth.key;
  if (sa_new->i_auth.key)
    EVP_PKEY_up_ref (sa_new->i_auth.key);

  sa_new->r_auth.data = vec_dup (sa_old->r_auth.data);
  sa_new->r_auth.key = sa_old->r_auth.key;
  if (sa_new->r_auth.key)
    EVP_PKEY_up_ref (sa_new->r_auth.key);

  sa_new->i_id.data = vec_dup (sa_old->i_id.data);
  sa_new->r_id.data = vec_dup (sa_old->r_id.data);

  /* RFC 7296 section 2.18: the side which initiated the rekey is the
     original initiator of the new IKE SA, and its Child SAs are stored
     relative to it */
  if (sa_new->is_initiator != is_initiator)
    {
      ikev2_child_sa_t *c;

      sa_new->is_initiator = is_initiator;
      CLIB_SWAP (sa_new->iaddr, sa_new->raddr);
      CLIB_SWAP (sa_new->i_auth, sa_new->r_auth);
      CLIB_SWAP (sa_new->i_id, sa_new->r_id);
      vec_foreach (c, sa_new->childs)
	{
	  CLIB_SWAP (c->i_proposals, c->r_proposals);
	  CLIB_SWAP (c->tsi, c->tsr);
	  CLIB_SWAP (c->sk_ai, c->sk_ar);
	  CLIB_SWAP (c->sk_ei, c->sk_er);
	  CLIB_SWAP (c->salt_ei, c->salt_er);
	}
    }

  sa_old->profile_initiated = 0;
  sa_old->ike_rekey_time = 0;
  sa_old->is_tun_itf_set = 0;
  sa_old->tun_itf = ~0;
  sa_old->old_id_expiration = 0;
  sa_old->current_remote_id_mask = 0;
  sa_old->old_remote_id = 0;
  sa_old->old_remote_id_present = 0;
  sa_old->old_child_delete_pending = 0;
  sa_old->childs = 0;
  sa_old->sw_if_index = ~0;
}

static void
ikev2_process_sa_rekey (ikev2_sa_t *sa_new, ikev2_sa_t *sa_old,
			ikev2_sa_rekey_t *sa_rekey)
{
  ikev2_sa_transform_t *tr;

  if (ikev2_generate_sa_init_data (sa_new) != IKEV2_GENERATE_SA_INIT_OK)
    {
      sa_rekey->notify_type = IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD;
      return;
    }

  sa_new->r_proposals =
    ikev2_select_proposal (sa_new->i_proposals, IKEV2_PROTOCOL_IKE);

  /* the responder SPI of the new IKE SA is the one of this side */
  while (sa_new->r_proposals && !ikev2_local_spi_is_free (sa_new->r_proposals[0].spi))
    RAND_bytes ((u8 *) &sa_new->r_proposals[0].spi, sizeof (sa_new->r_proposals[0].spi));

  tr = ikev2_sa_get_td_for_type (sa_new->r_proposals, IKEV2_TRANSFORM_TYPE_DH);
  if (!tr || tr->dh_type != sa_new->dh_group)
    {
      sa_rekey->notify_type = IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD;
      return;
    }

  sa_rekey->notify_type = 0;
  sa_rekey->ispi = sa_new->i_proposals[0].spi;
  sa_rekey->rspi = sa_new->r_proposals[0].spi;
  sa_rekey->i_nonce = sa_new->i_nonce;
  sa_rekey->r_nonce = sa_new->r_nonce;
  sa_rekey->dh_group = sa_new->dh_group;
  sa_rekey->dh_shared_key = sa_new->dh_shared_key;
  sa_rekey->dh_private_key = sa_new->dh_private_key;
  sa_rekey->i_dh_data = sa_new->i_dh_data;
  sa_rekey->r_dh_data = sa_new->r_dh_data;
  sa_rekey->i_proposals = sa_new->i_proposals;
  sa_rekey->r_proposals = sa_new->r_proposals;

  sa_new->i_nonce = 0;
  sa_new->r_nonce = 0;
  sa_new->dh_shared_key = 0;
  sa_new->dh_private_key = 0;
  sa_new->i_dh_data = 0;
  sa_new->r_dh_data = 0;
  sa_new->i_proposals = 0;
  sa_new->r_proposals = 0;
}

/* the IKE SA rekey of this side ended without a new SA; a lifetime retries it */
static void
ikev2_local_sa_rekey_failed (vlib_main_t *vm, ikev2_sa_t *sa)
{
  log_err ("ispi %lx IKE SA rekey failed", sa->ispi);
  ikev2_sa_rekey_free (sa->local_sa_rekey);
  vec_free (sa->local_sa_rekey);
  if (sa->ike_rekey_time)
    sa->ike_rekey_time = vlib_time_now (vm) + IKEV2_IKE_REKEY_RETRY;
}

/* the response takes the one suite offered, with an SPI of the peer */
static int
ikev2_sa_rekey_resp_ok (ikev2_sa_proposal_t *offer, ikev2_sa_proposal_t *resp)
{
  ikev2_sa_transform_t *t, *o;

  if (vec_len (resp) != 1 || resp->protocol_id != IKEV2_PROTOCOL_IKE || !resp->spi ||
      vec_len (resp->transforms) != vec_len (offer->transforms))
    return 0;

  vec_foreach (t, resp->transforms)
    {
      vec_foreach (o, offer->transforms)
	if (o->type == t->type && o->transform_id == t->transform_id &&
	    vec_is_equal (o->attrs, t->attrs))
	  break;
      if (o == vec_end (offer->transforms))
	return 0;
    }

  return 1;
}

static int
ikev2_process_create_child_sa_req (vlib_main_t *vm, ikev2_sa_t *sa, ike_header_t *ike, u32 len,
				   ikev2_peer_rekey_t *peer)
{
  int p = 0;
  u8 payload = ike->nextpayload;
  u8 *plaintext = 0;
  ikev2_rekey_t *rekey;
  ike_payload_header_t *ikep;
  ikev2_notify_t *n = 0;
  ikev2_ts_t *tsi = 0;
  ikev2_ts_t *tsr = 0;
  ikev2_sa_proposal_t *proposal = 0;
  ikev2_child_sa_t *child_sa;
  int handled = 0;
  u8 error_notify = 0;
  u32 dlen = 0;
  u16 plen;
  const u8 *nonce = 0;
  int nonce_len = 0;
  u8 use_transport_mode = 0;
  ikev2_sa_t sar;

  clib_memset (&sar, 0, sizeof (sar));

  if (sa->is_initiator)
    {
      if (ip_addr_version (&sa->raddr) == AF_IP4)
	log_debug ("ispi %lx rspi %lx CREATE_CHILD_SA received from %U",
		   clib_host_to_net_u64 (ike->ispi), clib_host_to_net_u64 (ike->rspi),
		   format_ip4_address, &ip_addr_v4 (&sa->raddr));
      else
	log_debug ("ispi %lx rspi %lx CREATE_CHILD_SA received from %U",
		   clib_host_to_net_u64 (ike->ispi), clib_host_to_net_u64 (ike->rspi),
		   format_ip6_address, &ip_addr_v6 (&sa->raddr));
    }
  else if (ip_addr_version (&sa->iaddr) == AF_IP4)
    log_debug ("ispi %lx rspi %lx CREATE_CHILD_SA received from %U",
	       clib_host_to_net_u64 (ike->ispi), clib_host_to_net_u64 (ike->rspi),
	       format_ip4_address, &ip_addr_v4 (&sa->iaddr));
  else
    log_debug ("ispi %lx rspi %lx CREATE_CHILD_SA received from %U",
	       clib_host_to_net_u64 (ike->ispi), clib_host_to_net_u64 (ike->rspi),
	       format_ip6_address, &ip_addr_v6 (&sa->iaddr));

  plaintext = ikev2_decrypt_sk_payload (sa, ike, &payload, len, &dlen);

  if (!plaintext)
    goto cleanup_and_exit;

  /* process encrypted payload */
  p = 0;
  while (payload != IKEV2_PAYLOAD_NONE)
    {
      ikep = (ike_payload_header_t *) & plaintext[p];
      int current_length = dlen - p;
      if (!ikev2_check_payload_length (ikep, current_length, &plen))
	goto cleanup_and_exit;

      if (payload == IKEV2_PAYLOAD_SA)
	{
	  proposal = ikev2_parse_sa_payload (ikep, current_length);
	}
      else if (payload == IKEV2_PAYLOAD_KE)
	{
	  if (!ikev2_parse_ke_payload (ikep, current_length, &sar,
				       &sar.i_dh_data))
	    goto cleanup_and_exit;
	}
      else if (payload == IKEV2_PAYLOAD_NOTIFY)
	{
	  ikev2_notify_t *n0;
	  n0 = ikev2_parse_notify_payload (ikep, current_length);
	  if (!n0)
	    goto cleanup_and_exit;
	  if (n0->msg_type == IKEV2_NOTIFY_MSG_REKEY_SA)
	    {
	      ikev2_notify_free (&n);
	      n = n0;
	    }
	  else
	    {
	      if (n0->msg_type == IKEV2_NOTIFY_MSG_USE_TRANSPORT_MODE)
		use_transport_mode = 1;
	      /* RFC 7296 section 3.10.1: types 1-16383 are errors */
	      if (n0->msg_type && n0->msg_type < 16384)
		error_notify = 1;
	      ikev2_notify_free (&n0);
	    }
	}
      else if (payload == IKEV2_PAYLOAD_DELETE)
	{
	  sa->del = ikev2_parse_delete_payload (ikep, current_length);
	}
      else if (payload == IKEV2_PAYLOAD_VENDOR)
	{
	  ikev2_parse_vendor_payload (ikep);
	}
      else if (payload == IKEV2_PAYLOAD_NONCE)
	{
	  nonce_len = ikev2_parse_nonce_payload (ikep, current_length, &nonce);
	  if (nonce_len <= 0)
	    goto cleanup_and_exit;
	}
      else if (payload == IKEV2_PAYLOAD_TSI)
	{
	  tsi = ikev2_parse_ts_payload (ikep, current_length);
	}
      else if (payload == IKEV2_PAYLOAD_TSR)
	{
	  tsr = ikev2_parse_ts_payload (ikep, current_length);
	}
      else
	{
	  ikev2_log_unknown_payload (ikep, payload);
	  if (ikep->flags & IKEV2_PAYLOAD_FLAG_CRITICAL)
	    {
	      sa->unsupported_cp = payload;
	      goto cleanup_and_exit;
	    }
	}
      payload = ikep->nextpayload;
      p += plen;
    }

  if (!proposal || !nonce ||
      (proposal->protocol_id != IKEV2_PROTOCOL_ESP &&
       proposal->protocol_id != IKEV2_PROTOCOL_IKE))
    {
      /* An error response to a locally initiated rekey carries no SA payload.
	 That exchange is over: stop reporting a rekey in progress, or every
	 later request from the peer is refused with TEMPORARY_FAILURE. The
	 response is matched by message ID to the request that opened the
	 record: liveness probes use IDs of their own, and a late answer to an
	 earlier attempt must not discard the record of a retry. A valid error
	 Notify is a handled response, not a malformed packet, and needs no
	 reply. */
      if (ike_hdr_is_response (ike))
	{
	  if (vec_len (sa->rekey) && clib_net_to_host_u32 (ike->msgid) == sa->rekey[0].msg_id)
	    vec_reset_length (sa->rekey);
	  if (error_notify && vec_len (sa->local_sa_rekey))
	    ikev2_local_sa_rekey_failed (vm, sa);
	  handled = error_notify ? 2 : 0;
	}
      goto cleanup_and_exit;
    }

  use_transport_mode &= ikev2_transport_mode_capable (sa);

  if (ike_hdr_is_request (ike) && sa->is_initiator && proposal->protocol_id == IKEV2_PROTOCOL_ESP)
    {
      rekey = &peer->child;
      rekey->protocol_id = IKEV2_PROTOCOL_ESP;
      child_sa = n ? ikev2_sa_get_child (sa, n->spi, n->protocol_id, 0) : 0;
      if (child_sa && !child_sa->local_sa_id)
	child_sa = 0;
      peer->additional_child = n == 0;
      if (!n)
	{
	  ikev2_child_sa_t *existing;
	  vec_foreach (existing, sa->childs)
	    if (existing->local_sa_id && vec_len (tsi) == 1 && vec_len (tsr) == 1 &&
		ikev2_ts_cmp (tsi, existing->tsr) && ikev2_ts_cmp (tsr, existing->tsi))
	      {
		child_sa = existing;
		break;
	      }
	}
      peer->child_index = child_sa ? child_sa - sa->childs : INDEX_INVALID;
      if (n && (!child_sa || n->protocol_id != IKEV2_PROTOCOL_ESP))
	{
	  /* RFC 7296 section 2.25: a rekey of a Child SA that does not exist is
	     answered with CHILD_SA_NOT_FOUND carrying the SPI from REKEY_SA. */
	  rekey->notify_type = IKEV2_NOTIFY_MSG_CHILD_SA_NOT_FOUND;
	  rekey->spi = n->spi;
	}
      /* shortcut: one additional Child until Delete; widen with multi-Child rekey support. */
      else if (vec_len (sa->rekey) || vec_len (sa->local_sa_rekey) || sa->old_remote_id_present)
	rekey->notify_type = IKEV2_NOTIFY_MSG_TEMPORARY_FAILURE;
      else if (peer->additional_child && vec_len (sa->childs) != 1)
	rekey->notify_type = IKEV2_NOTIFY_MSG_NO_ADDITIONAL_SAS;
      else if (!peer->additional_child && vec_len (sa->childs) != 1)
	rekey->notify_type = IKEV2_NOTIFY_MSG_TEMPORARY_FAILURE;
      else if (!child_sa || vec_len (tsi) != 1 || vec_len (tsr) != 1 ||
	       !ikev2_ts_cmp (tsi, child_sa->tsr) || !ikev2_ts_cmp (tsr, child_sa->tsi))
	rekey->notify_type = IKEV2_NOTIFY_MSG_TS_UNACCEPTABLE;
      else
	{
	  rekey->r_proposal = ikev2_select_proposal (proposal, IKEV2_PROTOCOL_ESP);
	  if (!rekey->r_proposal)
	    rekey->notify_type = IKEV2_NOTIFY_MSG_NO_PROPOSAL_CHOSEN;
	  else
	    {
	      ikev2_sa_transform_t *dh =
		ikev2_sa_get_td_for_type (rekey->r_proposal, IKEV2_TRANSFORM_TYPE_DH);
	      if (dh && (dh->dh_type != sar.dh_group || vec_len (sar.i_dh_data) != dh->key_len))
		{
		  peer->keys.dh_group = dh->dh_type;
		  rekey->notify_type = IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD;
		}
	      else if (sar.dh_group && !dh)
		rekey->notify_type = IKEV2_NOTIFY_MSG_NO_PROPOSAL_CHOSEN;
	      else if (sar.dh_group)
		{
		  peer->keys.dh_group = sar.dh_group;
		  peer->keys.i_dh_data = sar.i_dh_data;
		  sar.i_dh_data = 0;
		  if (ikev2_generate_dh (&peer->keys, dh) < 0)
		    rekey->notify_type = IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD;
		  else
		    rekey->kex = 1;
		}
	    }
	}
      if (rekey->notify_type)
	{
	  ikev2_sa_free_proposal_vector (&rekey->r_proposal);
	  ikev2_sa_free_proposal_vector (&proposal);
	  vec_free (tsi);
	  vec_free (tsr);
	}
      else
	{
	  vec_add (peer->keys.i_nonce, nonce, nonce_len);
	  peer->keys.r_nonce = vec_new (u8, nonce_len);
	  if (RAND_bytes (peer->keys.r_nonce, nonce_len) != 1)
	    goto cleanup_and_exit;
	  /* Install the selected suite, not the peer's unselected alternatives. */
	  rekey->i_proposal = vec_dup (rekey->r_proposal);
	  rekey->i_proposal->transforms = vec_dup (rekey->r_proposal->transforms);
	  ikev2_sa_transform_t *transform;
	  vec_foreach (transform, rekey->i_proposal->transforms)
	    transform->attrs = vec_dup (transform->attrs);
	  ikev2_sa_proposal_t *offer;
	  vec_foreach (offer, proposal)
	    if (offer->proposal_num == rekey->r_proposal->proposal_num &&
		offer->protocol_id == rekey->r_proposal->protocol_id)
	      {
		rekey->i_proposal->spi = offer->spi;
		break;
	      }
	  ikev2_sa_free_proposal_vector (&proposal);
	  rekey->tsi = tsi;
	  rekey->tsr = tsr;
	  rekey->use_transport_mode = use_transport_mode;
	}
    }
  else if (ike_hdr_is_response (ike) && vec_len (sa->local_sa_rekey))
    {
      /* RFC 7296 section 2.18: the response to the IKE SA rekey of this side */
      ikev2_sa_rekey_t *sr = sa->local_sa_rekey;
      ikev2_sa_t keys = {
	.dh_group = sr->dh_group,
	.dh_private_key = sr->dh_private_key,
	.r_dh_data = sar.i_dh_data,
      };
      ikev2_sa_transform_t *dh = ikev2_sa_get_td_for_type (proposal, IKEV2_TRANSFORM_TYPE_DH);

      if (tsi || tsr || !ikev2_sa_rekey_resp_ok (sr->i_proposals, proposal) || !dh ||
	  sar.dh_group != sr->dh_group || ikev2_complete_dh (&keys, dh) < 0)
	{
	  vec_free (keys.dh_shared_key);
	  ikev2_sa_free_proposal_vector (&proposal);
	  ikev2_local_sa_rekey_failed (vm, sa);
	  handled = 2;
	  goto cleanup_and_exit;
	}

      sr->rspi = proposal->spi;
      sr->r_proposals = proposal;
      proposal = 0;
      vec_add (sr->r_nonce, nonce, nonce_len);
      sr->r_dh_data = sar.i_dh_data;
      sar.i_dh_data = 0;
      sr->dh_shared_key = keys.dh_shared_key;
    }
  else if (ike_hdr_is_response (ike))
    {
      rekey = sa->rekey;
      if (vec_len (rekey) == 0)
	goto cleanup_and_exit;
      rekey->notify_type = 0;
      rekey->protocol_id = proposal->protocol_id;
      rekey->i_proposal =
	ikev2_select_proposal (proposal, IKEV2_PROTOCOL_ESP);
      rekey->i_proposal->spi = rekey->spi;
      rekey->r_proposal = proposal;
      rekey->tsi = tsi;
      rekey->tsr = tsr;
      rekey->use_transport_mode = use_transport_mode;
      if (sa->is_initiator)
	{
	  vec_reset_length (sa->r_nonce);
	  vec_add (sa->r_nonce, nonce, nonce_len);
	}
      else
	{
	  /* the KEYMAT follows the roles of this exchange, which this side,
	     the responder of the IKE SA, initiated */
	  peer->keys.i_nonce = vec_dup (sa->r_nonce);
	  vec_add (peer->keys.r_nonce, nonce, nonce_len);
	}
      child_sa = ikev2_sa_get_child (sa, rekey->ispi, IKEV2_PROTOCOL_ESP, 1);
      if (child_sa)
	{
	  child_sa->rekey_retries = 0;
	}
    }
  else if (vec_len (sa->rekey) || vec_len (sa->local_sa_rekey))
    {
      /* RFC 7296 section 2.25: a request while a rekey of this side is in
	 progress is refused, the peer retries */
      peer->child.protocol_id = proposal->protocol_id;
      peer->child.notify_type = IKEV2_NOTIFY_MSG_TEMPORARY_FAILURE;
      ikev2_sa_free_proposal_vector (&proposal);
      vec_free (tsi);
      vec_free (tsr);
    }
  else if (proposal[0].protocol_id == IKEV2_PROTOCOL_IKE)
    {
      /* RFC 7296 section 2.18: either side rekeys the IKE SA */
      ikev2_sa_rekey_t *sa_rekey;
      if (tsi || tsr)
	goto cleanup_and_exit;
      sar.i_proposals = proposal;
      vec_add (sar.i_nonce, nonce, nonce_len);
      vec_add2 (sa->sa_rekey, sa_rekey, 1);
      ikev2_process_sa_rekey (&sar, sa, sa_rekey);
    }
  else
    {
      if (n)
	{
	  child_sa = ikev2_sa_get_child (sa, n->spi, n->protocol_id, 1);
	  if (!child_sa)
	    {
	      log_err ("child SA spi %x not found", n->spi);
	      goto cleanup_and_exit;
	    }
	  vec_add2 (sa->rekey, rekey, 1);
	  rekey->notify_type = 0;
	  rekey->kex = 0;
	  rekey->use_transport_mode = use_transport_mode;
	  rekey->protocol_id = n->protocol_id;
	  rekey->spi = n->spi;
	  /* the Child being rekeyed, matched by its initiator SPI like a
	     locally initiated rekey, so the dispatcher replaces this Child */
	  rekey->ispi = n->spi;
	  if (sa->old_remote_id_present)
	    {
	      rekey->notify_type = IKEV2_NOTIFY_MSG_TEMPORARY_FAILURE;
	      vec_free (proposal);
	      vec_free (tsr);
	      vec_free (tsi);
	    }
	  else if (!ikev2_process_create_child_sa_rekey (
		     sa, &sar, rekey, proposal, tsi, tsr, nonce, nonce_len))
	    {
	      ikev2_sa_free_proposal_vector (&proposal);
	      vec_free (tsr);
	      vec_free (tsi);
	    }
	}
      else
	{
	  /* create new child SA */
	  vec_add2 (sa->new_child, rekey, 1);
	  rekey->notify_type = 0;
	  rekey->kex = 0;
	  rekey->use_transport_mode = use_transport_mode;
	  /* Tunnel protection holds ITP_MAX_N_SA_IN inbound SAs and a rekey needs
	     one of them for its grace period, so refuse a Child SA past that
	     capacity instead of evicting a live one (RFC 7296 section 1.3). The
	     reused slot may hold pointers owned by a live Child: clear it. */
	  if (vec_len (sa->childs) >= ITP_MAX_N_SA_IN - 1)
	    {
	      clib_memset (rekey, 0, sizeof (*rekey));
	      rekey->notify_type = IKEV2_NOTIFY_MSG_NO_ADDITIONAL_SAS;
	      ikev2_sa_free_proposal_vector (&proposal);
	      vec_free (tsr);
	      vec_free (tsi);
	    }
	  else if (!ikev2_process_create_child_sa_rekey (sa, &sar, rekey, proposal, tsi, tsr, nonce,
							 nonce_len))
	    {
	      ikev2_sa_free_proposal_vector (&proposal);
	      vec_free (tsr);
	      vec_free (tsi);
	    }
	}
    }
  ikev2_notify_free (&n);
  ikev2_sa_free_all_vec (&sar);
  return 1;

cleanup_and_exit:
  ikev2_notify_free (&n);
  vec_free (proposal);
  vec_free (tsr);
  vec_free (tsi);
  ikev2_sa_free_all_vec (&sar);
  return handled;
}

static u8 *
ikev2_sa_generate_authmsg_with_key (ikev2_sa_t *sa, int is_responder, u8 *key)
{
  u8 *authmsg = 0;
  u8 *data;
  u8 *nonce;
  ikev2_id_t *id;
  u8 *packet_data;
  ikev2_sa_transform_t *tr_prf;

  tr_prf =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);
  if (!tr_prf || !key)
    return 0;

  if (is_responder)
    {
      id = &sa->r_id;
      nonce = sa->i_nonce;
      packet_data = sa->last_sa_init_res_packet_data;
    }
  else
    {
      id = &sa->i_id;
      nonce = sa->r_nonce;
      packet_data = sa->last_sa_init_req_packet_data;
    }

  data = vec_new (u8, 4);
  data[0] = id->type;
  vec_append (data, id->data);

  u8 *id_hash = ikev2_calc_prf (tr_prf, key, data);
  vec_append (authmsg, packet_data);
  vec_append (authmsg, nonce);
  vec_append (authmsg, id_hash);
  vec_free (id_hash);
  vec_free (data);

  return authmsg;
}

static u8 *
ikev2_sa_generate_authmsg (ikev2_sa_t *sa, int is_responder)
{
  return ikev2_sa_generate_authmsg_with_key (sa, is_responder,
					     is_responder ? sa->sk_pr : sa->sk_pi);
}

static int
ikev2_match_profile (const ikev2_profile_t *p, const ikev2_id_t *id_loc,
		     const ikev2_id_t *id_rem, int is_initiator)
{
  /* on the initiator, IDi is always present and must match
   * however on the responder, IDr (which is our local id) is optional */
  if ((is_initiator || id_loc->type != 0) &&
      !ikev2_is_id_equal (&p->loc_id, id_loc))
    return 0;

  /* on the initiator, we might not have configured a specific remote id
   * however on the responder, the remote id should always be configured */
  if ((!is_initiator || p->rem_id.type != 0) &&
      !ikev2_is_id_equal (&p->rem_id, id_rem))
    return 0;

  return 1;
}

/* a profile with a table only takes the peers in it */
static int
ikev2_profile_in_sa_table (const ikev2_profile_t *p, const ikev2_sa_t *sa)
{
  return p->table_id == ~0 ||
	 fib_table_find (ikev2_sa_fib_proto (sa), p->table_id) == ikev2_sa_fib_index (sa);
}

static int
ikev2_ts_cmp (ikev2_ts_t * ts1, ikev2_ts_t * ts2)
{
  if (ts1->ts_type == ts2->ts_type && ts1->protocol_id == ts2->protocol_id &&
      ts1->start_port == ts2->start_port && ts1->end_port == ts2->end_port &&
      !ip_address_cmp (&ts1->start_addr, &ts2->start_addr) &&
      !ip_address_cmp (&ts1->end_addr, &ts2->end_addr))
    return 1;

  return 0;
}

static void
ikev2_sa_match_ts (ikev2_sa_t * sa)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p;
  ikev2_ts_t *ts, *p_tsi, *p_tsr, *tsi = 0, *tsr = 0;
  ikev2_id_t *id_rem, *id_loc;

  pool_foreach (p, km->profiles)  {

    if (sa->is_initiator)
      {
        p_tsi = &p->loc_ts;
        p_tsr = &p->rem_ts;
        id_rem = &sa->r_id;
        id_loc = &sa->i_id;
      }
    else
      {
        p_tsi = &p->rem_ts;
        p_tsr = &p->loc_ts;
        id_rem = &sa->i_id;
        id_loc = &sa->r_id;
      }

    /* an initiator takes the profile it started the exchange with */
    if (sa->is_initiator && p - km->profiles != sa->profile_index)
      continue;

    if (!ikev2_profile_in_sa_table (p, sa) ||
	!ikev2_match_profile (p, id_loc, id_rem, sa->is_initiator))
      continue;

    sa->profile_index = p - km->profiles;

    vec_foreach(ts, sa->childs[0].tsi)
      {
        if (ikev2_ts_cmp(p_tsi, ts))
          {
            vec_add1 (tsi, ts[0]);
            break;
          }
      }

    vec_foreach(ts, sa->childs[0].tsr)
      {
        if (ikev2_ts_cmp(p_tsr, ts))
          {
            vec_add1 (tsr, ts[0]);
            break;
          }
      }

    break;
  }

  if (tsi && tsr)
    {
      vec_free (sa->childs[0].tsi);
      vec_free (sa->childs[0].tsr);
      sa->childs[0].tsi = tsi;
      sa->childs[0].tsr = tsr;
    }
  else
    {
      vec_free (tsi);
      vec_free (tsr);
      sa->state = IKEV2_STATE_TS_UNACCEPTABLE;
      log_debug ("ispi %lx SA state changed to TS_UNACCEPTABLE", sa->ispi);
    }
}

static int
ikev2_verify_peer_auth (ikev2_sa_t *sa, ikev2_profile_t *p, ikev2_sa_transform_t *tr_prf,
			u8 *key_pad, ikev2_id_t *id_rem, u8 auth_method, u8 *peer_auth_data,
			u8 *authmsg)
{
  if (!tr_prf || !authmsg)
    return 0;

  if (auth_method == IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
    {
      u8 *psk, *auth;
      int match;

      if (!p->auth.data || p->auth.method != IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
	return 0;

      psk = ikev2_calc_prf (tr_prf, p->auth.data, key_pad);
      auth = ikev2_calc_prf (tr_prf, psk, authmsg);
      /* the whole PRF output must match; comparing only as many bytes
       * as the peer sent would accept a truncated or empty AUTH payload */
      match = vec_len (auth) > 0 && vec_len (auth) == vec_len (peer_auth_data) &&
	      !CRYPTO_memcmp (auth, peer_auth_data, vec_len (auth));
      vec_free (psk);
      vec_free (auth);
      if (!match)
	log_err ("shared key mismatch! ispi %lx", sa->ispi);
      return match;
    }
  else if (ikev2_auth_method_is_signature (auth_method))
    {
      EVP_PKEY *key = p->auth.key;
      int verified;

      if (!ikev2_auth_method_is_signature (p->auth.method))
	return 0;

      if (p->ca_store)
	key = ikev2_verify_peer_cert (p->ca_store, sa->peer_certs, id_rem);
      if (!key)
	return 0;

      if (auth_method == IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE)
	/* never without the notify exchange */
	verified = ikev2_sa_sig_hashes_exchanged (sa) &&
		   ikev2_verify_digital_sign (key, peer_auth_data, authmsg);
      else
	/* Method 1 is accepted for an rsa-sig profile even after the
	 * notify exchange: releases of this plugin that announce the
	 * hashes without implementing method 14 sign this way. A
	 * digital-signature profile takes method 14 only. */
	verified = p->auth.method == IKEV2_AUTH_METHOD_RSA_SIG &&
		   ikev2_verify_sign (key, peer_auth_data, authmsg) == 1;

      if (p->ca_store)
	EVP_PKEY_free (key);

      if (!verified)
	log_err ("cert verification failed! ispi %lx", sa->ispi);
      return verified;
    }

  return 0;
}

static ikev2_profile_t *
ikev2_select_profile (vlib_main_t *vm, ikev2_main_t *km, ikev2_sa_t *sa,
		      ikev2_sa_transform_t *tr_prf, u8 *key_pad)
{
  ikev2_profile_t *ret = 0, *p;
  ikev2_id_t *id_rem, *id_loc;
  ikev2_auth_t *sa_auth;

  if (sa->is_initiator)
    {
      id_rem = &sa->r_id;
      id_loc = &sa->i_id;
      sa_auth = &sa->r_auth;
    }
  else
    {
      id_rem = &sa->i_id;
      id_loc = &sa->r_id;
      sa_auth = &sa->i_auth;
    }

  /* RFC 8784 Table 1: if USE_PPK was exchanged, responder MUST receive
   * PPK_IDENTITY in IKE_AUTH request */
  if (!sa->is_initiator && sa->use_ppk && !sa->ppk_id_received)
    {
      log_err ("USE_PPK negotiated but no PPK_IDENTITY! ispi %lx", sa->ispi);
      return 0;
    }

  pool_foreach (p, km->profiles)
    {
      /* an initiator authenticates the responder against the profile it
       * started the exchange with, not against any profile that matches */
      if (sa->is_initiator && p - km->profiles != sa->profile_index)
	continue;

      if (!ikev2_profile_in_sa_table (p, sa))
	continue;

      if (!ikev2_match_profile (p, id_loc, id_rem, sa->is_initiator))
	continue;

      if (sa->is_initiator)
	{
	  u8 *authmsg = ikev2_sa_generate_authmsg (sa, 1);
	  int ok = ikev2_verify_peer_auth (sa, p, tr_prf, key_pad, id_rem, sa_auth->method,
					   sa_auth->data, authmsg);
	  vec_free (authmsg);
	  if (ok)
	    {
	      sa->state = IKEV2_STATE_AUTHENTICATED;
	      log_debug ("ispi %lx SA state changed to AUTHENTICATED", sa->ispi);
	      sa->auth_timestamp = vlib_time_now (vm);
	      ret = p;
	      break;
	    }
	  continue;
	}

      /* Responder RFC 8784 Table 1 handling */
      if (!sa->use_ppk)
	{
	  if (p->ppk.enabled && p->ppk.mandatory)
	    {
	      log_err ("PPK mandatory on profile %v but initiator did not use PPK! ispi %lx",
		       p->name, sa->ispi);
	      continue;
	    }
	  u8 *authmsg = ikev2_sa_generate_authmsg (sa, 0);
	  int ok = ikev2_verify_peer_auth (sa, p, tr_prf, key_pad, id_rem, sa_auth->method,
					   sa_auth->data, authmsg);
	  vec_free (authmsg);
	  if (ok)
	    {
	      sa->ppk_used = 0;
	      sa->state = IKEV2_STATE_AUTHENTICATED;
	      log_debug ("ispi %lx SA state changed to AUTHENTICATED", sa->ispi);
	      sa->auth_timestamp = vlib_time_now (vm);
	      ret = p;
	      break;
	    }
	}
      else if (ikev2_ppk_match (&p->ppk, sa->ppk_id_type, sa->ppk_id))
	{
	  /* RFC 8784 Table 1: matching PPK_ID -> MUST verify with PPK;
	   * do NOT downgrade to NO_PPK_AUTH on secret mismatch */
	  u8 *sk_pi = ikev2_ppk_derive_key (tr_prf, p->ppk.secret, sa->sk_pi);
	  if (!sk_pi)
	    continue;
	  u8 *authmsg = ikev2_sa_generate_authmsg_with_key (sa, 0, sk_pi);
	  int ok = ikev2_verify_peer_auth (sa, p, tr_prf, key_pad, id_rem, sa_auth->method,
					   sa_auth->data, authmsg);
	  vec_free (authmsg);
	  ikev2_vec_zero_free (&sk_pi);
	  if (ok)
	    {
	      if (ikev2_apply_ppk_keys (sa, p->ppk.secret) != 0)
		{
		  log_err ("PPK key derivation failed! ispi %lx", sa->ispi);
		  continue;
		}
	      sa->ppk_used = 1;
	      sa->state = IKEV2_STATE_AUTHENTICATED;
	      log_debug ("ispi %lx SA state changed to AUTHENTICATED", sa->ispi);
	      sa->auth_timestamp = vlib_time_now (vm);
	      ret = p;
	      break;
	    }
	}
      else if (!(p->ppk.enabled && p->ppk.mandatory) && sa->no_ppk_auth)
	{
	  /* RFC 8784 Table 1: PPK_ID unknown/unconfigured, profile allows
	   * non-PPK, and initiator supplied NO_PPK_AUTH -> verify fallback */
	  u8 *authmsg = ikev2_sa_generate_authmsg_with_key (sa, 0, sa->sk_pi);
	  int ok = ikev2_verify_peer_auth (sa, p, tr_prf, key_pad, id_rem, sa_auth->method,
					   sa->no_ppk_auth, authmsg);
	  vec_free (authmsg);
	  if (ok)
	    {
	      sa->ppk_used = 0;
	      sa->state = IKEV2_STATE_AUTHENTICATED;
	      log_debug ("ispi %lx SA state changed to AUTHENTICATED", sa->ispi);
	      sa->auth_timestamp = vlib_time_now (vm);
	      ret = p;
	      break;
	    }
	}
      else
	{
	  log_err ("PPK_ID mismatch and fallback disallowed! ispi %lx", sa->ispi);
	}
    }
  return ret;
}

static void
ikev2_sa_auth (ikev2_sa_t *sa, vlib_main_t *vm)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *sel_p = 0;
  ikev2_sa_transform_t *tr_prf;
  u8 *psk, *authmsg, *key_pad;

  tr_prf =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);

  if (sa->is_initiator)
    {
      if (sa->peer_auth_failed)
	{
	  log_err ("responder returned AUTHENTICATION_FAILED! ispi %lx", sa->ispi);
	  sa->state = IKEV2_STATE_AUTH_FAILED;
	  log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
	  return;
	}

      if (sa->use_ppk)
	{
	  if (sa->ppk_id_received)
	    {
	      /* Responder confirmed PPK; drop saved non-PPK keys */
	      sa->ppk_used = 1;
	      ikev2_vec_zero_free (&sa->sk_d_no_ppk);
	      ikev2_vec_zero_free (&sa->sk_pi_no_ppk);
	      ikev2_vec_zero_free (&sa->sk_pr_no_ppk);
	      vec_free (sa->no_ppk_auth);
	    }
	  else if (sa->ppk_mandatory)
	    {
	      log_err ("PPK mandatory but responder did not echo PPK_IDENTITY! ispi %lx", sa->ispi);
	      sa->state = IKEV2_STATE_AUTH_FAILED;
	      log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
	      return;
	    }
	  else if (sa->sk_d_no_ppk && sa->sk_pi_no_ppk && sa->sk_pr_no_ppk)
	    {
	      /* Responder declined PPK and fell back to NO_PPK_AUTH; restore
	       * original non-PPK SK_d, SK_pi, SK_pr */
	      log_warn ("responder declined PPK, falling back to non-PPK, ispi %lx", sa->ispi);
	      sa->ppk_used = 0;
	      ikev2_vec_zero_free (&sa->sk_d);
	      ikev2_vec_zero_free (&sa->sk_pi);
	      ikev2_vec_zero_free (&sa->sk_pr);
	      sa->sk_d = sa->sk_d_no_ppk;
	      sa->sk_pi = sa->sk_pi_no_ppk;
	      sa->sk_pr = sa->sk_pr_no_ppk;
	      sa->sk_d_no_ppk = 0;
	      sa->sk_pi_no_ppk = 0;
	      sa->sk_pr_no_ppk = 0;
	    }
	  else
	    {
	      log_err ("PPK fallback requested but non-PPK keys missing! ispi %lx", sa->ispi);
	      sa->state = IKEV2_STATE_AUTH_FAILED;
	      log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
	      return;
	    }
	}
      else if (sa->ppk_id_received)
	{
	  log_err ("unexpected PPK_IDENTITY from responder when PPK not negotiated! ispi %lx",
		   sa->ispi);
	  sa->state = IKEV2_STATE_AUTH_FAILED;
	  log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
	  return;
	}
    }

  /* only shared key and signatures */
  if (!(sa->i_auth.method == IKEV2_AUTH_METHOD_SHARED_KEY_MIC ||
	ikev2_auth_method_is_signature (sa->i_auth.method)))
    {
      log_err ("unsupported authentication method %u", sa->i_auth.method);
      sa->state = IKEV2_STATE_AUTH_FAILED;
      log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
      return;
    }

  key_pad = format (0, "%s", IKEV2_KEY_PAD);
  sel_p = ikev2_select_profile (vm, km, sa, tr_prf, key_pad);

  if (sel_p)
    {
      ASSERT (sa->state == IKEV2_STATE_AUTHENTICATED);
      sa->udp_encap = sel_p->udp_encap;
      sa->ipsec_over_udp_port = sel_p->ipsec_over_udp_port;

      if (!sa->is_initiator)
	{
	  vec_free (sa->r_id.data);
	  sa->r_id.data = vec_dup (sel_p->loc_id.data);
	  sa->r_id.type = sel_p->loc_id.type;
	  sa->i_id.data = vec_dup (sel_p->rem_id.data);
	  sa->i_id.type = sel_p->rem_id.type;

	  /* generate our auth data */
	  authmsg = ikev2_sa_generate_authmsg (sa, 1);
	  if (sel_p->auth.method == IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
	    {
	      vec_free (sa->r_auth.data);
	      psk = ikev2_calc_prf (tr_prf, sel_p->auth.data, key_pad);
	      sa->r_auth.data = ikev2_calc_prf (tr_prf, psk, authmsg);
	      sa->r_auth.method = IKEV2_AUTH_METHOD_SHARED_KEY_MIC;
	      vec_free (psk);
	    }
	  else if (ikev2_auth_method_is_signature (sel_p->auth.method))
	    {
	      vec_free (sa->r_auth.data);
	      /* Answer with the method the initiator used. By using method 14
	       * it proved that it implements it; a peer that announced the
	       * hashes and still signed with method 1 would not understand a
	       * method 14 answer. */
	      if (sa->i_auth.method == IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE)
		{
		  int pss = sel_p->auth.method == IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE;

		  sa->r_auth.data =
		    ikev2_calc_digital_sign (km->pkey, sa->peer_sig_hashes, pss, authmsg);
		  sa->r_auth.method = IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE;
		}
	      else
		{
		  sa->r_auth.data = ikev2_calc_sign (km->pkey, authmsg);
		  sa->r_auth.method = IKEV2_AUTH_METHOD_RSA_SIG;
		}
	      if (!sa->r_auth.data)
		{
		  log_err ("signing the AUTH payload failed! ispi %lx", sa->ispi);
		  sa->state = IKEV2_STATE_AUTH_FAILED;
		  vec_free (authmsg);
		  vec_free (key_pad);
		  return;
		}
	    }
	  vec_free (authmsg);

	  /* select transforms for 1st child sa */
	  ikev2_sa_free_proposal_vector (&sa->childs[0].r_proposals);
	  sa->childs[0].r_proposals =
	    ikev2_select_proposal (sa->childs[0].i_proposals,
				   IKEV2_PROTOCOL_ESP);

	  if (~0 != sel_p->tun_itf)
	    {
	      sa->is_tun_itf_set = 1;
	      sa->tun_itf = sel_p->tun_itf;
	    }
	}

      sa->childs[0].use_transport_mode &= ikev2_transport_mode_capable (sa);
    }
  else
    {
      log_err ("authentication failed, no matching profile found! ispi %lx", sa->ispi);
      sa->state = IKEV2_STATE_AUTH_FAILED;
      log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
    }
  vec_free (key_pad);
  ikev2_sa_free_peer_certs (sa);
}

static u8 *
ikev2_calc_init_auth_data (ikev2_sa_t *sa, ikev2_sa_transform_t *tr_prf, u8 auth_method,
			   u8 *psk_secret, u8 *authmsg, u8 *out_method)
{
  ikev2_main_t *km = &ikev2_main;

  if (!authmsg)
    return 0;

  if (auth_method == IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
    {
      u8 *key_pad = format (0, "%s", IKEV2_KEY_PAD);
      u8 *psk = ikev2_calc_prf (tr_prf, psk_secret, key_pad);
      u8 *auth = ikev2_calc_prf (tr_prf, psk, authmsg);
      vec_free (psk);
      vec_free (key_pad);
      *out_method = IKEV2_AUTH_METHOD_SHARED_KEY_MIC;
      return auth;
    }
  else
    {
      int strict = auth_method == IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE;

      if (ikev2_sa_sig_hashes_exchanged (sa))
	{
	  *out_method = IKEV2_AUTH_METHOD_DIGITAL_SIGNATURE;
	  return ikev2_calc_digital_sign (km->pkey, sa->peer_sig_hashes, strict, authmsg);
	}
      else if (!strict)
	{
	  *out_method = IKEV2_AUTH_METHOD_RSA_SIG;
	  return ikev2_calc_sign (km->pkey, authmsg);
	}
      else
	{
	  log_err ("ispi %lx the peer did not send SIGNATURE_HASH_ALGORITHMS, "
		   "the profile requires the digital signature method",
		   sa->ispi);
	  return 0;
	}
    }
}

static void
ikev2_sa_auth_init (ikev2_sa_t *sa)
{
  u8 *authmsg, *psk_secret = 0;
  u8 orig_method = sa->i_auth.method;
  u8 out_method = orig_method;
  ikev2_sa_transform_t *tr_prf;

  tr_prf = ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_PRF);

  /* only shared key and signatures */
  if (!(orig_method == IKEV2_AUTH_METHOD_SHARED_KEY_MIC ||
	ikev2_auth_method_is_signature (orig_method)))
    {
      log_err ("unsupported authentication method %u", orig_method);
      sa->state = IKEV2_STATE_AUTH_FAILED;
      log_debug ("ispi %lx SA state changed to AUTH_FAILED", sa->ispi);
      return;
    }

  if (orig_method == IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
    {
      psk_secret = sa->i_auth.data;
      sa->i_auth.data = 0;
    }
  else
    vec_free (sa->i_auth.data);

  authmsg = ikev2_sa_generate_authmsg (sa, 0);
  sa->i_auth.data =
    ikev2_calc_init_auth_data (sa, tr_prf, orig_method, psk_secret, authmsg, &out_method);
  sa->i_auth.method = out_method;
  vec_free (authmsg);

  if (!sa->i_auth.data)
    {
      log_err ("signing/computing the AUTH payload failed! ispi %lx", sa->ispi);
      sa->state = IKEV2_STATE_AUTH_FAILED;
      ikev2_vec_zero_free (&psk_secret);
      return;
    }

  /* RFC 8784 §3: when PPK is optional, also compute NO_PPK_AUTH using
   * the original (non-PPK) SK_pi' */
  vec_free (sa->no_ppk_auth);
  if (sa->use_ppk && !sa->ppk_mandatory && sa->sk_pi_no_ppk)
    {
      u8 no_ppk_method = orig_method;
      u8 *no_ppk_msg = ikev2_sa_generate_authmsg_with_key (sa, 0, sa->sk_pi_no_ppk);
      sa->no_ppk_auth =
	ikev2_calc_init_auth_data (sa, tr_prf, orig_method, psk_secret, no_ppk_msg, &no_ppk_method);
      vec_free (no_ppk_msg);
    }

  ikev2_vec_zero_free (&psk_secret);
}

static u32
ikev2_mk_local_sa_id (u32 sai, u32 ci, u32 ti)
{
  return (0x80000000 | (ti << 24) | (sai << 12) | ci);
}

static u32
ikev2_mk_remote_sa_id (u32 sai, u32 ci, u32 ti)
{
  return (0xc0000000 | (ti << 24) | (sai << 12) | ci);
}

typedef struct
{
  u32 sw_if_index;
  u32 salt_local;
  u32 salt_remote;
  u32 local_sa_id;
  u32 old_local_sa_id;
  u32 remote_sa_id;
  ipsec_sa_flags_t flags;
  u32 local_spi;
  u32 remote_spi;
  ipsec_crypto_alg_t encr_type;
  ipsec_integ_alg_t integ_type;
  ip_address_t local_ip;
  ip_address_t remote_ip;
  ipsec_key_t loc_ckey, rem_ckey, loc_ikey, rem_ikey;
  u8 is_rekey;
  u32 old_remote_sa_id;
  u16 ipsec_over_udp_port;
  u16 src_port;
  u16 dst_port;
  u32 anti_replay_window_size;
  u32 fib_index;
  int status;
} ikev2_add_ipsec_tunnel_args_t;

static void
ikev2_add_tunnel_from_main (ikev2_add_ipsec_tunnel_args_t * a)
{
  ikev2_main_t *km = &ikev2_main;
  u32 sw_if_index;
  int rv = 0;
  u8 created_ipip = 0;
  fib_protocol_t fproto =
    ip_addr_version (&a->local_ip) == AF_IP4 ? FIB_PROTOCOL_IP4 : FIB_PROTOCOL_IP6;
  u32 table_id = fib_table_get_table_id (a->fib_index, fproto);
  tunnel_t tun_in = {
    .t_flags = TUNNEL_FLAG_NONE,
    .t_encap_decap_flags = TUNNEL_ENCAP_DECAP_FLAG_NONE,
    .t_dscp = 0,
    .t_mode = TUNNEL_MODE_P2P,
    .t_table_id = table_id,
    .t_hop_limit = 255,
    .t_src = a->remote_ip,
    .t_dst = a->local_ip,
  };
  tunnel_t tun_out = {
    .t_flags = TUNNEL_FLAG_NONE,
    .t_encap_decap_flags = TUNNEL_ENCAP_DECAP_FLAG_NONE,
    .t_dscp = 0,
    .t_mode = TUNNEL_MODE_P2P,
    .t_table_id = table_id,
    .t_hop_limit = 255,
    .t_src = a->local_ip,
    .t_dst = a->remote_ip,
  };

  if (~0 == a->sw_if_index)
    {
      /* no tunnel associated with the SA/profile - create a new one */
      rv = km->ipip_add_tunnel_fn_ptr (
	IPIP_TRANSPORT_IP4, ~0, &ip_addr_46 (&a->local_ip), &ip_addr_46 (&a->remote_ip),
	a->fib_index, TUNNEL_ENCAP_DECAP_FLAG_NONE, IP_DSCP_CS0, TUNNEL_MODE_P2P, &sw_if_index);
      created_ipip = rv == 0;

      if (rv == VNET_API_ERROR_IF_ALREADY_EXISTS)
	{
	  if (hash_get (km->sw_if_indices, sw_if_index))
	    /* interface is managed by IKE; proceed with updating SAs */
	    rv = 0;
	}
      if (!rv)
	hash_set1 (km->sw_if_indices, sw_if_index);
    }
  else
    {
      sw_if_index = a->sw_if_index;
    }

  if (rv)
    {
      log_err ("installing ipip tunnel failed! local spi: %x", a->local_spi);
      a->status = rv;
      return;
    }

  u32 *sas_in = NULL;
  u32 existing_out;
  u32 *s;
  /* ipsec_tun_protect_update replaces the whole inbound SA set, so a parallel
     Child SA must carry the inbound SAs of its siblings forward or they stop
     receiving (RFC 7296 section 2.8). Seed from the current set; a fresh tunnel
     has none, and a rekey already has the old SA in it. Add the new one (and
     the old on a rekey) if absent. The responder caps parallel Child SAs below
     ITP_MAX_N_SA_IN; any remaining overflow, such as two IKE SAs sharing one
     tunnel, makes ipsec_tun_protect_update fail and the install roll back with
     an error rather than drop a live SA. */
  if (ipsec_tun_protect_get_sa_ids (sw_if_index, &existing_out, &sas_in))
    sas_in = NULL;
  u32 new_ids[2];
  u32 n_new = 0;
  if (a->old_remote_sa_id)
    new_ids[n_new++] = a->old_remote_sa_id;
  new_ids[n_new++] = a->remote_sa_id;
  for (u32 i = 0; i < n_new; i++)
    {
      u8 present = 0;
      vec_foreach (s, sas_in)
	if (*s == new_ids[i])
	  {
	    present = 1;
	    break;
	  }
      if (!present)
	vec_add1 (sas_in, new_ids[i]);
    }

  rv = ipsec_sa_add_and_lock (a->local_sa_id, a->local_spi, IPSEC_PROTOCOL_ESP,
			      a->encr_type, &a->loc_ckey, a->integ_type,
			      &a->loc_ikey, a->flags, a->salt_local,
			      a->src_port, a->dst_port, 0, &tun_out, NULL);
  if (rv)
    goto err0;

  rv = ipsec_sa_add_and_lock (
    a->remote_sa_id, a->remote_spi, IPSEC_PROTOCOL_ESP, a->encr_type, &a->rem_ckey, a->integ_type,
    &a->rem_ikey, (a->flags | IPSEC_SA_FLAG_IS_INBOUND), a->salt_remote, a->ipsec_over_udp_port,
    a->ipsec_over_udp_port, a->anti_replay_window_size, &tun_in, NULL);
  if (rv)
    goto err1;

  rv = ipsec_tun_protect_update (sw_if_index, NULL, a->local_sa_id, sas_in);
  if (rv)
    goto err2;

  if (a->is_rekey)
    ipsec_sa_unlock_id (a->old_local_sa_id);

  if (a->sw_if_index != INDEX_INVALID)
    vnet_sw_interface_admin_up (vnet_get_main (), sw_if_index);
  a->status = 0;
  return;

err2:
  ipsec_sa_unlock_id (a->remote_sa_id);
err1:
  ipsec_sa_unlock_id (a->local_sa_id);
err0:
  vec_free (sas_in);
  if (created_ipip)
    {
      int delete_rv = km->ipip_del_tunnel_fn_ptr (sw_if_index);
      if (!delete_rv)
	hash_unset (km->sw_if_indices, sw_if_index);
      else
	log_err ("IPIP rollback failed: %d after SA install error %d", delete_rv, rv);
    }
  a->status = rv;
}

static int
ikev2_create_tunnel_interface (vlib_main_t *vm, ikev2_sa_t *sa, ikev2_child_sa_t *child,
			       u32 sa_index, u32 child_index, u8 is_rekey, u8 kex,
			       u32 old_local_sa_id, u32 old_remote_sa_id, ikev2_sa_t *exchange)
{
  clib_thread_index_t thread_index = vlib_get_thread_index ();
  ikev2_main_t *km = &ikev2_main;
  ipsec_crypto_alg_t encr_type;
  ipsec_integ_alg_t integ_type;
  ikev2_profile_t *p = 0;
  ikev2_sa_transform_t *tr;
  ikev2_sa_proposal_t *proposals;
  u8 is_aead = 0;
  ikev2_add_ipsec_tunnel_args_t a;

  clib_memset (&a, 0, sizeof (a));
  a.status = VNET_API_ERROR_UNSPECIFIED;
  /* The result is returned through the synchronous main-thread RPC path. */
  if (thread_index != 0)
    return VNET_API_ERROR_UNSPECIFIED;

  child->timestamp = vlib_time_now (vm);

  if (!child->r_proposals)
    {
      sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
      log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
      return 1;
    }

  if (sa->is_initiator)
    {
      ip_address_copy (&a.local_ip, &sa->iaddr);
      ip_address_copy (&a.remote_ip, &sa->raddr);
      proposals = child->r_proposals;
      a.local_spi = child->r_proposals[0].spi;
      a.remote_spi = child->i_proposals[0].spi;
    }
  else
    {
      ip_address_copy (&a.local_ip, &sa->raddr);
      ip_address_copy (&a.remote_ip, &sa->iaddr);
      proposals = child->i_proposals;
      a.local_spi = child->i_proposals[0].spi;
      a.remote_spi = child->r_proposals[0].spi;
    }

  a.flags = IPSEC_SA_FLAG_USE_ANTI_REPLAY;
  if (sa->profile_index != ~0)
    {
      ikev2_profile_t *profile = pool_elt_at_index (km->profiles, sa->profile_index);
      a.anti_replay_window_size = profile->anti_replay_window_size;
    }
  if (sa->udp_encap)
    {
      a.flags |= IPSEC_SA_FLAG_IS_TUNNEL;
      a.flags |= IPSEC_SA_FLAG_UDP_ENCAP;
    }
  else if (ikev2_non_ipip_tunnel (sa) && !child->use_transport_mode)
    a.flags |= IPSEC_SA_FLAG_IS_TUNNEL;
  if (ikev2_natt_active (sa))
    a.flags |= IPSEC_SA_FLAG_UDP_ENCAP;
  a.is_rekey = is_rekey;

  tr = ikev2_sa_get_td_for_type (proposals, IKEV2_TRANSFORM_TYPE_ESN);
  if (tr && tr->esn_type)
    a.flags |= IPSEC_SA_FLAG_USE_ESN;

  tr = ikev2_sa_get_td_for_type (proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  if (tr)
    {
      if (tr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_NULL)
	encr_type = IPSEC_CRYPTO_ALG_NONE;
      else if (tr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_AES_CBC && tr->key_len)
	{
	  switch (tr->key_len)
	    {
	    case 16:
	      encr_type = IPSEC_CRYPTO_ALG_AES_CBC_128;
	      break;
	    case 24:
	      encr_type = IPSEC_CRYPTO_ALG_AES_CBC_192;
	      break;
	    case 32:
	      encr_type = IPSEC_CRYPTO_ALG_AES_CBC_256;
	      break;
	    default:
	      sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
	      log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
	      return 1;
	      break;
	    }
	}
      else if (tr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR && tr->key_len)
	{
	  switch (tr->key_len)
	    {
	    case 16:
	      encr_type = IPSEC_CRYPTO_ALG_AES_CTR_128;
	      break;
	    case 24:
	      encr_type = IPSEC_CRYPTO_ALG_AES_CTR_192;
	      break;
	    case 32:
	      encr_type = IPSEC_CRYPTO_ALG_AES_CTR_256;
	      break;
	    default:
	      sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
	      log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
	      return 1;
	      break;
	    }
	}
      else if (tr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_AES_GCM_16
	       && tr->key_len)
	{
	  switch (tr->key_len)
	    {
	    case 16:
	      encr_type = IPSEC_CRYPTO_ALG_AES_GCM_128;
	      break;
	    case 24:
	      encr_type = IPSEC_CRYPTO_ALG_AES_GCM_192;
	      break;
	    case 32:
	      encr_type = IPSEC_CRYPTO_ALG_AES_GCM_256;
	      break;
	    default:
	      sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
	      log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
	      return 1;
	      break;
	    }
	  is_aead = 1;
	}
      else if (tr->encr_type == IKEV2_TRANSFORM_ENCR_TYPE_CHACHA20_POLY1305 && tr->key_len == 32)
	{
	  encr_type = IPSEC_CRYPTO_ALG_CHACHA20_POLY1305;
	  is_aead = 1;
	}
      else
	{
	  sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
	  log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
	  return 1;
	}
    }
  else
    {
      sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
      log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
      return 1;
    }
  if (!is_aead)
    {
      tr = ikev2_sa_get_td_for_type (proposals, IKEV2_TRANSFORM_TYPE_INTEG);
      if (tr)
	{
	  switch (tr->integ_type)
	    {
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_128_GMAC:
	      if (encr_type != IPSEC_CRYPTO_ALG_NONE)
		{
		  sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
		  log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
		  return 1;
		}
	      encr_type = IPSEC_CRYPTO_ALG_AES_NULL_GMAC_128;
	      integ_type = IPSEC_INTEG_ALG_NONE;
	      is_aead = 1;
	      break;
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_192_GMAC:
	      if (encr_type != IPSEC_CRYPTO_ALG_NONE)
		{
		  sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
		  log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
		  return 1;
		}
	      encr_type = IPSEC_CRYPTO_ALG_AES_NULL_GMAC_192;
	      integ_type = IPSEC_INTEG_ALG_NONE;
	      is_aead = 1;
	      break;
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_256_GMAC:
	      if (encr_type != IPSEC_CRYPTO_ALG_NONE)
		{
		  sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
		  log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
		  return 1;
		}
	      encr_type = IPSEC_CRYPTO_ALG_AES_NULL_GMAC_256;
	      integ_type = IPSEC_INTEG_ALG_NONE;
	      is_aead = 1;
	      break;
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_256_128:
	      integ_type = IPSEC_INTEG_ALG_SHA_256_128;
	      break;
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_384_192:
	      integ_type = IPSEC_INTEG_ALG_SHA_384_192;
	      break;
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA2_512_256:
	      integ_type = IPSEC_INTEG_ALG_SHA_512_256;
	      break;
	    case IKEV2_TRANSFORM_INTEG_TYPE_AUTH_HMAC_SHA1_96:
	      integ_type = IPSEC_INTEG_ALG_SHA1_96;
	      break;
	    default:
	      sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
	      log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
	      return 1;
	    }
	}
      else
	{
	  sa->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
	  log_debug ("ispi %lx SA state changed to NO_PROPOSAL_CHOSEN", sa->ispi);
	  return 1;
	}
    }
  else
    {
      integ_type = IPSEC_INTEG_ALG_NONE;
    }

  a.encr_type = encr_type;
  a.integ_type = integ_type;
  ikev2_calc_child_keys (sa, child, kex, exchange);

  if (sa->is_initiator)
    {
      if (encr_type == IPSEC_CRYPTO_ALG_AES_NULL_GMAC_128 ||
	  encr_type == IPSEC_CRYPTO_ALG_AES_NULL_GMAC_192 ||
	  encr_type == IPSEC_CRYPTO_ALG_AES_NULL_GMAC_256)
	{
	  ipsec_mk_key (&a.loc_ckey, child->sk_ai, vec_len (child->sk_ai));
	  ipsec_mk_key (&a.rem_ckey, child->sk_ar, vec_len (child->sk_ar));
	}
      else
	{
	  ipsec_mk_key (&a.loc_ikey, child->sk_ai, vec_len (child->sk_ai));
	  ipsec_mk_key (&a.rem_ikey, child->sk_ar, vec_len (child->sk_ar));
	  ipsec_mk_key (&a.loc_ckey, child->sk_ei, vec_len (child->sk_ei));
	  ipsec_mk_key (&a.rem_ckey, child->sk_er, vec_len (child->sk_er));
	}
      if (is_aead)
	{
	  a.salt_remote = child->salt_er;
	  a.salt_local = child->salt_ei;
	}
      a.dst_port = a.src_port = sa->ipsec_over_udp_port;
    }
  else
    {
      if (encr_type == IPSEC_CRYPTO_ALG_AES_NULL_GMAC_128 ||
	  encr_type == IPSEC_CRYPTO_ALG_AES_NULL_GMAC_192 ||
	  encr_type == IPSEC_CRYPTO_ALG_AES_NULL_GMAC_256)
	{
	  ipsec_mk_key (&a.loc_ckey, child->sk_ar, vec_len (child->sk_ar));
	  ipsec_mk_key (&a.rem_ckey, child->sk_ai, vec_len (child->sk_ai));
	}
      else
	{
	  ipsec_mk_key (&a.loc_ikey, child->sk_ar, vec_len (child->sk_ar));
	  ipsec_mk_key (&a.rem_ikey, child->sk_ai, vec_len (child->sk_ai));
	  ipsec_mk_key (&a.loc_ckey, child->sk_er, vec_len (child->sk_er));
	  ipsec_mk_key (&a.rem_ckey, child->sk_ei, vec_len (child->sk_ei));
	}
      if (is_aead)
	{
	  a.salt_remote = child->salt_ei;
	  a.salt_local = child->salt_er;
	}
      a.dst_port =
	ikev2_natt_active (sa) ? sa->dst_port : sa->ipsec_over_udp_port;
      a.src_port = sa->ipsec_over_udp_port;
    }

  if (sa->profile_initiated && sa->profile_index != ~0)
    p = pool_elt_at_index (km->profiles, sa->profile_index);

  if (p && p->lifetime)
    {
      child->time_to_expiration = vlib_time_now (vm) + p->lifetime;
      if (p->lifetime_jitter)
	{
	  // This is not much better than rand(3), which Coverity warns
	  // is unsuitable for security applications; random_u32 is
	  // however fast. If this perturbance to the expiration time
	  // needs to use a better RNG then we may need to use something
	  // like /dev/urandom which has significant overhead.
	  u32 rnd = (u32) (vlib_time_now (vm) * 1e6);
	  rnd = random_u32 (&rnd);

	  child->time_to_expiration += 1 + (rnd % p->lifetime_jitter);
	}
    }

  if (thread_index & 0xffffffc0)
    log_err ("error: thread index exceeds max range 0x3f!");

  /* Vector indices shift on Delete; SA IDs must not reuse a live slot. */
  u32 remote_mask = is_rekey && !sa->current_remote_id_mask ? 0x800 : 0;
  u32 local_base = ikev2_mk_local_sa_id (sa_index, 0, thread_index);
  u32 remote_base = ikev2_mk_remote_sa_id (sa_index, 0, thread_index) | remote_mask;
  const u32 slot_mask = 0x7ff;
  uword used[0x800 / BITS (uword)] = { 0 };
  ikev2_child_sa_t *existing;

  if ((old_local_sa_id & ~slot_mask) == local_base)
    clib_bitmap_set_no_check (used, old_local_sa_id & slot_mask, 1);
  if ((old_remote_sa_id & ~slot_mask) == remote_base)
    clib_bitmap_set_no_check (used, old_remote_sa_id & slot_mask, 1);
  if (sa->old_remote_id_present && (sa->old_remote_id & ~slot_mask) == remote_base)
    clib_bitmap_set_no_check (used, sa->old_remote_id & slot_mask, 1);
  vec_foreach (existing, sa->childs)
    {
      if (existing == child)
	continue;
      if ((existing->local_sa_id & ~slot_mask) == local_base)
	clib_bitmap_set_no_check (used, existing->local_sa_id & slot_mask, 1);
      if ((existing->remote_sa_id & ~slot_mask) == remote_base)
	clib_bitmap_set_no_check (used, existing->remote_sa_id & slot_mask, 1);
    }
  child_index = 0x800;
  for (u32 i = 0; i < ARRAY_LEN (used); i++)
    {
      if (~used[i])
	{
	  child_index = i * BITS (uword) + log2_first_set (~used[i]);
	  break;
	}
    }
  if (child_index == 0x800)
    {
      log_err ("error: no free child SA ID");
      return 1;
    }

  if (child_index & 0xfffff000 || sa_index & 0xfffff000)
    log_err ("error: sa/child index exceeds max range 0xfff!");

  child->local_sa_id = a.local_sa_id = ikev2_mk_local_sa_id (sa_index, child_index, thread_index);

  u32 remote_sa_id = ikev2_mk_remote_sa_id (sa_index, child_index,
					    thread_index);

  if (is_rekey)
    {
      a.old_local_sa_id = old_local_sa_id;
      /* create a new remote SA ID to keep the old SA for a bit longer
       * so the peer has some time to swap their SAs */

      /* use most significat bit of child index part in id */
      u32 mask = 0x800;
      if (!sa->current_remote_id_mask)
	remote_sa_id |= mask;
      a.old_remote_sa_id = old_remote_sa_id;
    }
  else
    a.old_remote_sa_id = old_remote_sa_id;

  child->remote_sa_id = a.remote_sa_id = remote_sa_id;

  a.sw_if_index = (sa->is_tun_itf_set ? sa->tun_itf : ~0);
  a.fib_index = ikev2_sa_fib_index (sa);
  a.ipsec_over_udp_port = sa->ipsec_over_udp_port;

  vlib_rpc_call_main_thread (ikev2_add_tunnel_from_main, (u8 *) &a, sizeof (a));
  if (a.status)
    {
      child->local_sa_id = child->remote_sa_id = 0;
      return a.status;
    }
  if (is_rekey)
    {
      sa->current_remote_id_mask ^= 0x800;
      sa->old_remote_id = old_remote_sa_id;
      sa->old_id_expiration = 3.0;
      sa->old_remote_id_present = 1;
    }
  return 0;
}

typedef struct
{
  ip46_address_t local_ip;
  ip46_address_t remote_ip;
  u32 remote_sa_id;
  u32 old_remote_sa_id;
  u32 local_sa_id;
  u32 survivor_local_sa_id;
  u32 sw_if_index;
  u32 fib_index;
  int status;
} ikev2_del_ipsec_tunnel_args_t;

static void
ikev2_del_tunnel_from_main (ikev2_del_ipsec_tunnel_args_t *a)
{
  ikev2_main_t *km = &ikev2_main;
  u32 ipip_sw_if_index = INDEX_INVALID;
  u32 sw_if_index = a->sw_if_index;

  if (INDEX_INVALID == sw_if_index)
    {
      ipip_tunnel_key_t key = {
	.src = a->local_ip,
	.dst = a->remote_ip,
	.transport = IPIP_TRANSPORT_IP4,
	.fib_index = a->fib_index,
      };
      sw_if_index = ipip_sw_if_index = km->ipip_tunnel_db_find_sw_if_index_fn_ptr (&key);
    }

  if (INDEX_INVALID != sw_if_index)
    {
      u32 sa_out, *sas_in = 0;
      int rv = ipsec_tun_protect_get_sa_ids (sw_if_index, &sa_out, &sas_in);
      /* Keep a live sibling even when the peer rejects the current Child. */
      if (!rv && (sa_out != a->local_sa_id || a->survivor_local_sa_id))
	{
	  for (u32 i = vec_len (sas_in); i > 0; i--)
	    if (sas_in[i - 1] == a->remote_sa_id || sas_in[i - 1] == a->old_remote_sa_id)
	      vec_del1 (sas_in, i - 1);
	  if (sa_out == a->local_sa_id)
	    sa_out = a->survivor_local_sa_id;
	  rv = ipsec_tun_protect_update (sw_if_index, NULL, sa_out, sas_in);
	  if (rv)
	    {
	      vec_free (sas_in);
	      a->status = rv;
	      return;
	    }
	  sw_if_index = ipip_sw_if_index = INDEX_INVALID;
	}
      else
	{
	  vec_free (sas_in);
	  if (INDEX_INVALID != a->sw_if_index)
	    vnet_sw_interface_admin_down (vnet_get_main (), sw_if_index);
	}
    }

  if (INDEX_INVALID != sw_if_index)
    {
      int rv = ipsec_tun_protect_del (sw_if_index, NULL);
      if (rv && rv != VNET_API_ERROR_NO_SUCH_ENTRY)
	{
	  a->status = rv;
	  return;
	}
    }

  if (INDEX_INVALID != ipip_sw_if_index)
    {
      int rv = km->ipip_del_tunnel_fn_ptr (ipip_sw_if_index);
      if (rv)
	{
	  a->status = rv;
	  return;
	}
      hash_unset (km->sw_if_indices, ipip_sw_if_index);
    }

  ipsec_sa_unlock_id (a->remote_sa_id);
  ipsec_sa_unlock_id (a->local_sa_id);
  if (a->old_remote_sa_id)
    ipsec_sa_unlock_id (a->old_remote_sa_id);

  a->status = 0;
}

static int
ikev2_delete_tunnel_interface (vnet_main_t *vnm, ikev2_sa_t *sa, ikev2_child_sa_t *child)
{
  ikev2_del_ipsec_tunnel_args_t a;

  if (vlib_get_thread_index () != 0)
    return VNET_API_ERROR_UNSPECIFIED;

  /* not installed yet, e.g. an initiator waiting for IKE_AUTH: the SA IDs
     are 0, ikev2_mk_local_sa_id () never returns 0 */
  if (!child->local_sa_id)
    return 0;

  clib_memset (&a, 0, sizeof (a));
  a.status = VNET_API_ERROR_UNSPECIFIED;

  if (sa->is_initiator)
    {
      ip_address_to_46 (&sa->iaddr, &a.local_ip);
      ip_address_to_46 (&sa->raddr, &a.remote_ip);
    }
  else
    {
      ip_address_to_46 (&sa->raddr, &a.local_ip);
      ip_address_to_46 (&sa->iaddr, &a.remote_ip);
    }

  a.remote_sa_id = child->remote_sa_id;
  a.old_remote_sa_id = sa->old_remote_id_present ? sa->old_remote_id : 0;
  a.local_sa_id = child->local_sa_id;
  ikev2_child_sa_t *sibling;
  vec_foreach (sibling, sa->childs)
    if (sibling != child && sibling->local_sa_id)
      {
	a.survivor_local_sa_id = sibling->local_sa_id;
	break;
      }
  a.sw_if_index = (sa->is_tun_itf_set ? sa->tun_itf : ~0);
  a.fib_index = ikev2_sa_fib_index (sa);

  vlib_rpc_call_main_thread (ikev2_del_tunnel_from_main, (u8 *) &a, sizeof (a));
  if (a.status)
    {
      log_err ("deleting Child SA 0x%x failed: %d", child->local_sa_id, a.status);
      return a.status;
    }
  /* The delete unlocked and removed the rekey-grace SA, so the manager and any
     later Delete in this batch must not unlock it again. */
  if (a.old_remote_sa_id)
    sa->old_remote_id_present = 0;
  /* Later Deletes in the same batch must not select this Child as a survivor. */
  child->local_sa_id = 0;
  return 0;
}

static void
ikev2_add_invalid_ke_payload (ikev2_sa_t *sa, ikev2_payload_chain_t *chain)
{
  u8 *data = vec_new (u8, 2);
  ikev2_sa_transform_t *tr_dh =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_DH);
  ASSERT (tr_dh && tr_dh->dh_type);
  data[0] = (tr_dh->dh_type >> 8) & 0xff;
  data[1] = (tr_dh->dh_type) & 0xff;
  ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD, data);
  vec_free (data);
}

static void
ikev2_add_notify_payload (ikev2_sa_t *sa, ikev2_payload_chain_t *chain,
			  u16 notify_type)
{
  if (notify_type == IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD)
    ikev2_add_invalid_ke_payload (sa, chain);
  else
    ikev2_payload_add_notify (chain, notify_type, 0);
}

static void
ikev2_add_create_child_resp (ikev2_sa_t *sa, ikev2_rekey_t *rekey,
			     ikev2_payload_chain_t *chain)
{
  if (rekey->notify_type)
    {
      ikev2_add_notify_payload (sa, chain, rekey->notify_type);
      return;
    }

  ikev2_payload_add_sa (chain, rekey->r_proposal, 0);
  ikev2_payload_add_nonce (chain, sa->r_nonce);
  if (rekey->kex)
    ikev2_payload_add_ke (chain, sa->dh_group, sa->r_dh_data);
  ikev2_payload_add_ts (chain, rekey->tsi, IKEV2_PAYLOAD_TSI);
  ikev2_payload_add_ts (chain, rekey->tsr, IKEV2_PAYLOAD_TSR);
  if (rekey->use_transport_mode && ikev2_transport_mode_capable (sa))
    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_USE_TRANSPORT_MODE, 0);
}

/* RFC 7296 section 3.6: a signature goes with the certificate of its key */
static void
ikev2_payload_add_local_cert (ikev2_payload_chain_t *chain, ikev2_auth_t *auth)
{
  ikev2_main_t *km = &ikev2_main;

  if (km->local_cert && auth->method != IKEV2_AUTH_METHOD_SHARED_KEY_MIC)
    ikev2_payload_add_cert (chain, km->local_cert);
}

static u32
ikev2_generate_message (vlib_main_t *vm, u32 room, ikev2_sa_t *sa, ike_header_t *ike, void *user,
			udp_header_t *udp, ikev2_stats_t *stats)
{
  v8 *integ = 0;
  ike_payload_header_t *ph;
  u16 plen;
  u32 tlen = 0;

  ikev2_sa_transform_t *tr_encr, *tr_integ;
  tr_encr =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_ENCR);
  tr_integ =
    ikev2_sa_get_td_for_type (sa->r_proposals, IKEV2_TRANSFORM_TYPE_INTEG);

  ikev2_payload_chain_t *chain = 0;
  ikev2_payload_new_chain (chain);

  if (ike->exchange == IKEV2_EXCHANGE_SA_INIT)
    {
      if (sa->r_proposals == 0)
	{
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_NO_PROPOSAL_CHOSEN, 0);
	  sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	  log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	}
      else if (sa->dh_group == IKEV2_TRANSFORM_DH_TYPE_NONE)
	{
	  ikev2_add_invalid_ke_payload (sa, chain);
	  sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	  log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	}
      else if (sa->state == IKEV2_STATE_NOTIFY_AND_DELETE)
	{
	  u8 *data = vec_new (u8, 1);

	  data[0] = sa->unsupported_cp;
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_UNSUPPORTED_CRITICAL_PAYLOAD,
				    data);
	  vec_free (data);
	}
      else
	{
	  ASSERT (udp);

	  ike->rspi = clib_host_to_net_u64 (sa->rspi);
	  ikev2_payload_add_sa (chain, sa->r_proposals, 0);
	  ikev2_payload_add_ke (chain, sa->dh_group, sa->r_dh_data);
	  ikev2_payload_add_nonce (chain, sa->r_nonce);

	  u8 *nat_detection_sha1 =
	    ikev2_compute_nat_sha1 (clib_host_to_net_u64 (sa->ispi),
				    clib_host_to_net_u64 (sa->rspi),
				    &sa->raddr, udp->dst_port);
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_NAT_DETECTION_SOURCE_IP,
				    nat_detection_sha1);
	  vec_free (nat_detection_sha1);
	  nat_detection_sha1 =
	    ikev2_compute_nat_sha1 (clib_host_to_net_u64 (sa->ispi),
				    clib_host_to_net_u64 (sa->rspi),
				    &sa->iaddr, udp->src_port);
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_NAT_DETECTION_DESTINATION_IP,
				    nat_detection_sha1);
	  vec_free (nat_detection_sha1);

	  /* no profile is selected yet, so the answer states what this
	   * implementation supports, RFC 7427 section 4 */
	  if (sa->peer_sig_hashes)
	    {
	      u8 *sig_hashes = ikev2_sig_hashes_notify_data ();
	      ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_SIGNATURE_HASH_ALGORITHMS,
					sig_hashes);
	      vec_free (sig_hashes);
	      sa->sig_hashes_sent = 1;
	    }
	  if (sa->use_ppk)
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_USE_PPK, 0);
	}
    }
  else if (ike->exchange == IKEV2_EXCHANGE_IKE_AUTH)
    {
      if (sa->state == IKEV2_STATE_AUTHENTICATED)
	{
	  ikev2_payload_add_id (chain, &sa->r_id, IKEV2_PAYLOAD_IDR);
	  ikev2_payload_add_local_cert (chain, &sa->r_auth);
	  ikev2_payload_add_auth (chain, &sa->r_auth);
	  if (sa->ppk_used)
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_PPK_IDENTITY, 0);
	  ikev2_payload_add_sa (chain, sa->childs[0].r_proposals, 0);
	  ikev2_payload_add_ts (chain, sa->childs[0].tsi, IKEV2_PAYLOAD_TSI);
	  ikev2_payload_add_ts (chain, sa->childs[0].tsr, IKEV2_PAYLOAD_TSR);
	  if (sa->childs[0].use_transport_mode && ikev2_transport_mode_capable (sa))
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_USE_TRANSPORT_MODE, 0);
	}
      else if (sa->state == IKEV2_STATE_AUTH_FAILED)
	{
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_AUTHENTICATION_FAILED,
				    0);
	  sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	  log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	}
      else if (sa->state == IKEV2_STATE_TS_UNACCEPTABLE)
	{
	  ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_TS_UNACCEPTABLE,
				    0);
	  ikev2_payload_add_id (chain, &sa->r_id, IKEV2_PAYLOAD_IDR);
	  ikev2_payload_add_local_cert (chain, &sa->r_auth);
	  ikev2_payload_add_auth (chain, &sa->r_auth);
	  if (sa->ppk_used)
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_PPK_IDENTITY, 0);
	}
      else if (sa->state == IKEV2_STATE_NO_PROPOSAL_CHOSEN)
	{
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_NO_PROPOSAL_CHOSEN, 0);
	  ikev2_payload_add_id (chain, &sa->r_id, IKEV2_PAYLOAD_IDR);
	  ikev2_payload_add_local_cert (chain, &sa->r_auth);
	  ikev2_payload_add_auth (chain, &sa->r_auth);
	  if (sa->ppk_used)
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_PPK_IDENTITY, 0);
	  ikev2_payload_add_ts (chain, sa->childs[0].tsi, IKEV2_PAYLOAD_TSI);
	  ikev2_payload_add_ts (chain, sa->childs[0].tsr, IKEV2_PAYLOAD_TSR);
	}
      else if (sa->state == IKEV2_STATE_NOTIFY_AND_DELETE)
	{
	  u8 *data = vec_new (u8, 1);

	  data[0] = sa->unsupported_cp;
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_UNSUPPORTED_CRITICAL_PAYLOAD,
				    data);
	  vec_free (data);
	}
      else if (sa->state == IKEV2_STATE_SA_INIT)
	{
	  ikev2_payload_add_id (chain, &sa->i_id, IKEV2_PAYLOAD_IDI);
	  ikev2_payload_add_local_cert (chain, &sa->i_auth);
	  /* IDr is optional when sending INIT from the initiator */
	  ASSERT (sa->r_id.type != 0 || sa->is_initiator);
	  if (sa->r_id.type != 0)
	    ikev2_payload_add_id (chain, &sa->r_id, IKEV2_PAYLOAD_IDR);
	  ikev2_payload_add_auth (chain, &sa->i_auth);
	  if (sa->use_ppk)
	    {
	      u8 *ppk_notify = 0;
	      vec_add1 (ppk_notify, sa->ppk_id_type);
	      vec_append (ppk_notify, sa->ppk_id);
	      ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_PPK_IDENTITY, ppk_notify);
	      vec_free (ppk_notify);
	      if (!sa->ppk_mandatory && sa->no_ppk_auth)
		ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_NO_PPK_AUTH, sa->no_ppk_auth);
	    }
	  ikev2_payload_add_sa (chain, sa->childs[0].i_proposals, 0);
	  ikev2_payload_add_ts (chain, sa->childs[0].tsi, IKEV2_PAYLOAD_TSI);
	  ikev2_payload_add_ts (chain, sa->childs[0].tsr, IKEV2_PAYLOAD_TSR);
	  ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_INITIAL_CONTACT,
				    0);
	  if (ikev2_transport_mode_capable (sa))
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_USE_TRANSPORT_MODE, 0);
	}
      else
	{
	  sa->state = IKEV2_STATE_DELETED;
	  log_debug ("ispi %lx SA state changed to DELETED: unexpected IKE_AUTH", sa->ispi);
	  goto done;
	}
    }
  else if (ike->exchange == IKEV2_EXCHANGE_INFORMATIONAL)
    {
      /* RFC 7296 section 2.25: the Delete request could not be completed
	 right now; the records of its Child SAs are kept so that the peer
	 can repeat it. Checked first: the flag belongs to this response. */
      if (sa->delete_failed)
	{
	  ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_TEMPORARY_FAILURE, 0);
	  sa->delete_failed = 0;
	}
      /* if pending delete */
      else if (sa->del)
	{
	  if (sa->del[0].protocol_id == IKEV2_PROTOCOL_IKE)
	    {
	      if (ike_hdr_is_request (ike))
		ikev2_payload_add_delete (chain, sa->del);

	      /* The response to a request that deletes the IKE SA is an empty
	         INFORMATIONAL response. */
	      sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	      log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	    }
	  /* The response to a request that deletes ESP or AH SAs will contain
	     delete payloads for the paired SAs going in the other direction. */
	  else
	    {
	      ikev2_payload_add_delete (chain, sa->del);
	    }
	  vec_free (sa->del);
	  sa->del = 0;
	}
      /* AUTH_FAILED: send N(AUTHENTICATION_FAILED) on initiator request;
       * on received N(AUTHENTICATION_FAILED) delete SA without replying */
      else if (sa->state == IKEV2_STATE_AUTH_FAILED)
	{
	  if (ike_hdr_is_request (ike))
	    {
	      ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_AUTHENTICATION_FAILED, 0);
	      sa->state = IKEV2_STATE_NOTIFY_AND_DELETE;
	      log_debug ("ispi %lx SA state changed to NOTIFY_AND_DELETE", sa->ispi);
	    }
	  else
	    {
	      sa->state = IKEV2_STATE_DELETED;
	      log_debug ("ispi %lx SA state changed to DELETED: auth failed", sa->ispi);
	      goto done;
	    }
	}
      /* received unsupported critical payload */
      else if (sa->unsupported_cp)
	{
	  u8 *data = vec_new (u8, 1);

	  data[0] = sa->unsupported_cp;
	  ikev2_payload_add_notify (chain,
				    IKEV2_NOTIFY_MSG_UNSUPPORTED_CRITICAL_PAYLOAD,
				    data);
	  vec_free (data);
	  sa->unsupported_cp = 0;
	}
      else
	/* else send empty response */
	{
	  if (ike_hdr_is_response (ike))
	    {
	      ASSERT (stats != 0);
	      stats->n_keepalives++;
	      sa->stats.n_keepalives++;
	    }
	}
    }
  else if (ike->exchange == IKEV2_EXCHANGE_CREATE_CHILD_SA)
    {
      if (ike_hdr_is_response (ike) && user)
	{
	  ikev2_peer_rekey_t *peer = user;
	  if (peer->child.notify_type == IKEV2_NOTIFY_MSG_INVALID_KE_PAYLOAD)
	    {
	      u8 *data = vec_new (u8, 2);
	      data[0] = peer->keys.dh_group >> 8;
	      data[1] = peer->keys.dh_group & 0xff;
	      ikev2_payload_add_notify (chain, peer->child.notify_type, data);
	      vec_free (data);
	    }
	  else if (peer->child.notify_type == IKEV2_NOTIFY_MSG_CHILD_SA_NOT_FOUND)
	    {
	      ikev2_notify_t notify = { .protocol_id = IKEV2_PROTOCOL_ESP, .spi = peer->child.spi };
	      u32 spi = clib_host_to_net_u32 (notify.spi);
	      u8 *data = 0;
	      vec_add (data, (u8 *) &spi, sizeof (spi));
	      ikev2_payload_add_notify_2 (chain, peer->child.notify_type, data, &notify);
	      vec_free (data);
	    }
	  else if (peer->child.notify_type)
	    ikev2_add_notify_payload (sa, chain, peer->child.notify_type);
	  else
	    {
	      peer->keys.is_tun_itf_set = sa->is_tun_itf_set;
	      peer->keys.tun_itf = sa->tun_itf;
	      peer->keys.udp_encap = sa->udp_encap;
	      ikev2_add_create_child_resp (&peer->keys, &peer->child, chain);
	    }
	}
      else if (ike_hdr_is_request (ike) && vec_len (sa->local_sa_rekey))
	{
	  ikev2_sa_rekey_t *sr = sa->local_sa_rekey;

	  ikev2_payload_add_sa (chain, sr->i_proposals, 1);
	  ikev2_payload_add_nonce (chain, sr->i_nonce);
	  ikev2_payload_add_ke (chain, sr->dh_group, sr->i_dh_data);
	}
      else if (ike_hdr_is_request (ike))
	{
	  /* the request of a Child SA rekey of this side, in either role of
	     the IKE SA, carries the SPI, nonce and TS of this side first */
	  ikev2_sa_proposal_t *proposals = (ikev2_sa_proposal_t *) user;
	  ikev2_child_sa_t *c = &sa->childs[0];
	  ikev2_notify_t notify;
	  u8 *data = vec_new (u8, 4);
	  clib_memset (&notify, 0, sizeof (notify));
	  notify.protocol_id = IKEV2_PROTOCOL_ESP;
	  notify.spi = sa->is_initiator ? c->i_proposals->spi : c->r_proposals->spi;
	  *(u32 *) data = clib_host_to_net_u32 (notify.spi);

	  ikev2_payload_add_sa (chain, proposals, 0);
	  ikev2_payload_add_nonce (chain, sa->is_initiator ? sa->i_nonce : sa->r_nonce);
	  ikev2_payload_add_ts (chain, sa->is_initiator ? c->tsi : c->tsr, IKEV2_PAYLOAD_TSI);
	  ikev2_payload_add_ts (chain, sa->is_initiator ? c->tsr : c->tsi, IKEV2_PAYLOAD_TSR);
	  ikev2_payload_add_notify_2 (chain, IKEV2_NOTIFY_MSG_REKEY_SA, data,
				      &notify);
	  if (ikev2_transport_mode_capable (sa))
	    ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_USE_TRANSPORT_MODE, 0);

	  vec_free (data);
	}
      else if (vec_len (sa->rekey) > 0)
	{
	  ikev2_add_create_child_resp (sa, &sa->rekey[0], chain);
	  vec_del1 (sa->rekey, 0);
	}
      else if (vec_len (sa->new_child) > 0)
	{
	  ikev2_add_create_child_resp (sa, &sa->new_child[0], chain);
	  vec_del1 (sa->new_child, 0);
	}
      else if (vec_len (sa->sa_rekey) > 0)
	{
	  if (sa->sa_rekey[0].notify_type)
	    ikev2_add_notify_payload (sa, chain, sa->sa_rekey[0].notify_type);
	  else
	    {
	      ikev2_payload_add_sa (chain, sa->sa_rekey[0].r_proposals, 1);
	      ikev2_payload_add_nonce (chain, sa->sa_rekey[0].r_nonce);
	      ikev2_payload_add_ke (chain, sa->sa_rekey[0].dh_group,
				    sa->sa_rekey[0].r_dh_data);
	    }
	  vec_del1 (sa->sa_rekey, 0);
	}
      else if (sa->unsupported_cp)
	{
	  u8 *data = vec_new (u8, 1);

	  data[0] = sa->unsupported_cp;
	  ikev2_payload_add_notify (
	    chain, IKEV2_NOTIFY_MSG_UNSUPPORTED_CRITICAL_PAYLOAD, data);
	  vec_free (data);
	  sa->unsupported_cp = 0;
	}
      else
	{
	  ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_NO_ADDITIONAL_SAS,
				    0);
	}
    }

  /* IKEv2 header */
  ike->version = IKE_VERSION_2;
  ike->nextpayload = IKEV2_PAYLOAD_SK;
  tlen = sizeof (*ike);

  if (sa->is_initiator)
    ike->flags |= IKEV2_HDR_FLAG_INITIATOR;

  if (ike->exchange == IKEV2_EXCHANGE_SA_INIT)
    {
      tlen += vec_len (chain->data);
      ike->nextpayload = chain->first_payload_type;
      ike->length = clib_host_to_net_u32 (tlen);

      if (tlen > room)
	{
	  tlen = ~0;
	  goto done;
	}

      clib_memcpy_fast (ike->payload, chain->data, vec_len (chain->data));

      /* store whole IKE payload - needed for PSK auth */
      vec_reset_length (sa->last_sa_init_res_packet_data);
      vec_add (sa->last_sa_init_res_packet_data, ike, tlen);
    }
  else
    {
      ikev2_payload_chain_add_padding (chain, tr_encr->block_size);

      /* SK payload */
      plen = sizeof (*ph);
      ph = (ike_payload_header_t *) & ike->payload[0];
      ph->nextpayload = chain->first_payload_type;
      ph->flags = 0;
      int is_aead = ikev2_encr_is_aead (tr_encr->encr_type);
      int iv_len = is_aead ? IKEV2_GCM_IV_SIZE : tr_encr->block_size;
      plen += vec_len (chain->data) + iv_len;

      /* add space for hmac/tag */
      if (tr_integ)
	plen += tr_integ->key_trunc;
      else
	plen += IKEV2_GCM_ICV_SIZE;
      tlen += plen;

      if (tlen > room)
	{
	  tlen = ~0;
	  goto done;
	}

      /* payload and total length */
      ph->length = clib_host_to_net_u16 (plen);
      ike->length = clib_host_to_net_u32 (tlen);

      if (is_aead)
	{
	  if (!ikev2_encrypt_aead_data (sa, tr_encr, chain->data, ph->payload, (u8 *) ike,
					sizeof (*ike) + sizeof (*ph),
					ph->payload + plen - sizeof (*ph) - IKEV2_GCM_ICV_SIZE))
	    {
	      tlen = ~0;
	      goto done;
	    }
	}
      else
	{
	  if (!ikev2_encrypt_data (sa, tr_encr, chain->data, ph->payload))
	    {
	      tlen = ~0;
	      goto done;
	    }
	  integ =
	    ikev2_calc_integr (tr_integ,
			       sa->is_initiator ? sa->sk_ai : sa->sk_ar,
			       (u8 *) ike, tlen - tr_integ->key_trunc);
	  clib_memcpy_fast (ike->payload + tlen - tr_integ->key_trunc -
			    sizeof (*ike), integ, tr_integ->key_trunc);
	}

      /* Locally initiated exchanges must not overwrite a peer's response. */
      if (ike_hdr_is_response (ike))
	{
	  vec_reset_length (sa->last_res_packet_data);
	  vec_add (sa->last_res_packet_data, ike, tlen);
	  sa->last_msg_id = clib_net_to_host_u32 (ike->msgid);
	}
    }

done:
  ikev2_payload_destroy_chain (chain);
  vec_free (integ);
  return tlen;
}

static u32
ikev2_retransmit_sa_init_one (ikev2_sa_t * sa, ike_header_t * ike,
			      ip_address_t iaddr, ip_address_t raddr,
			      u32 rlen)
{
  u32 p = 0;
  ike_header_t *tmp;
  u8 payload = ike->nextpayload;

  if (sa->is_initiator || sa->ispi != clib_net_to_host_u64 (ike->ispi) ||
      ip_address_cmp (&sa->iaddr, &iaddr) || ip_address_cmp (&sa->raddr, &raddr))
    {
      return 0;
    }

  /* rlen is the length of the message, p an offset into its payloads */
  if (rlen < sizeof (*ike))
    return ~0;
  rlen -= sizeof (*ike);

  while (rlen - p >= sizeof (ike_payload_header_t) && payload != IKEV2_PAYLOAD_NONE)
    {
      ike_payload_header_t *ikep = (ike_payload_header_t *) & ike->payload[p];
      u32 plen = clib_net_to_host_u16 (ikep->length);

      if (plen < sizeof (ike_payload_header_t) || plen > rlen - p)
	return ~0;

      /* clib_memcmp () reports equality for a zero length */
      if (payload == IKEV2_PAYLOAD_NONCE && plen > sizeof (*ikep) &&
	  plen - sizeof (*ikep) == vec_len (sa->i_nonce) &&
	  !clib_memcmp (sa->i_nonce, ikep->payload, plen - sizeof (*ikep)))
	{
	  /* req is retransmit */
	  if (sa->state == IKEV2_STATE_SA_INIT)
	    {
	      sa->stats.n_init_retransmit++;
	      tmp = (ike_header_t *) sa->last_sa_init_res_packet_data;
	      u32 slen = clib_net_to_host_u32 (tmp->length);
	      ike->ispi = tmp->ispi;
	      ike->rspi = tmp->rspi;
	      ike->nextpayload = tmp->nextpayload;
	      ike->version = tmp->version;
	      ike->exchange = tmp->exchange;
	      ike->flags = tmp->flags;
	      ike->msgid = tmp->msgid;
	      ike->length = tmp->length;
	      clib_memcpy_fast (ike->payload, tmp->payload,
				slen - sizeof (*ike));
	      if (ip_addr_version (&raddr) == AF_IP4)
		log_debug ("ispi %lx IKE_SA_INIT retransmit from %U to %U", ike->ispi,
			   format_ip4_address, &ip_addr_v4 (&raddr), format_ip4_address,
			   &ip_addr_v4 (&iaddr));
	      else
		log_debug ("ispi %lx IKE_SA_INIT retransmit from %U to %U", ike->ispi,
			   format_ip6_address, &ip_addr_v6 (&raddr), format_ip6_address,
			   &ip_addr_v6 (&iaddr));
	      return slen;
	    }
	  /* else ignore req */
	  else
	    {
	      if (ip_addr_version (&raddr) == AF_IP4)
		log_debug ("ispi %lx IKE_SA_INIT ignore from %U to %U", ike->ispi,
			   format_ip4_address, &ip_addr_v4 (&raddr), format_ip4_address,
			   &ip_addr_v4 (&iaddr));
	      else
		log_debug ("ispi %lx IKE_SA_INIT ignore from %U to %U", ike->ispi,
			   format_ip6_address, &ip_addr_v6 (&raddr), format_ip6_address,
			   &ip_addr_v6 (&iaddr));
	      return ~0;
	    }
	}
      payload = ikep->nextpayload;
      p += plen;
    }

  return 0;
}

static u32
ikev2_retransmit_sa_init (ike_header_t * ike, ip_address_t iaddr,
			  ip_address_t raddr, u32 rlen)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *sa;
  u32 res;

  pool_foreach (sa, km->sas)
    {
      res = ikev2_retransmit_sa_init_one (sa, ike, iaddr, raddr, rlen);
      if (res)
	return res;
    }

  /* req is not retransmit */
  return 0;
}

/* The time to wait for the response to the n-th transmission of a request,
   doubled with each one, up to the liveness period. */
static f64
ikev2_req_timeout (u8 n_sent)
{
  f64 timeout = IKEV2_REQ_TIMEOUT * (1 << clib_min (n_sent - 1, 16));

  return clib_max (IKEV2_REQ_TIMEOUT, clib_min (timeout, (f64) ikev2_main.liveness_period));
}

static_always_inline int
ikev2_req_pending (ikev2_sa_t *sa)
{
  return vec_len (sa->req_packet_data) > 0;
}

/* Keeps a request of this side, as sent, for its retransmission. */
static void
ikev2_keep_req (vlib_main_t *vm, ikev2_sa_t *sa, ike_header_t *ike, u32 len)
{
  vec_reset_length (sa->req_packet_data);
  vec_add (sa->req_packet_data, ike, len);
  sa->req_n_sent = 1;
  sa->req_retransmit_time = vlib_time_now (vm) + ikev2_req_timeout (1);
}

/* The outstanding request is answered; the peer is alive, so the next
   liveness check is a period later. */
static void
ikev2_req_done (vlib_main_t *vm, ikev2_sa_t *sa)
{
  vec_reset_length (sa->req_packet_data);
  sa->liveness_period_check = vlib_time_now (vm) + ikev2_main.liveness_period;
}

/* The response to the outstanding request of this side. */
static int
ikev2_is_req_response (ikev2_sa_t *sa, ike_header_t *ike)
{
  ike_header_t *req = (ike_header_t *) sa->req_packet_data;

  return ike_hdr_is_response (ike) && ikev2_req_pending (sa) && req->msgid == ike->msgid &&
	 req->exchange == ike->exchange;
}

static u32
ikev2_retransmit_resp (ikev2_sa_t * sa, ike_header_t * ike)
{
  if (ike_hdr_is_response (ike))
    return 0;

  u32 msg_id = clib_net_to_host_u32 (ike->msgid);

  /* new req */
  if (msg_id > sa->last_msg_id || sa->last_msg_id == ~0)
    {
      return 0;
    }

  /* retransmitted req */
  if (msg_id == sa->last_msg_id)
    {
      ike_header_t *tmp = (ike_header_t *) sa->last_res_packet_data;
      ASSERT (!vec_len (sa->last_res_packet_data) ||
	      (vec_len (sa->last_res_packet_data) > sizeof (*ike) && ike_hdr_is_response (tmp) &&
	       clib_net_to_host_u32 (tmp->length) == vec_len (sa->last_res_packet_data)));
      if (vec_len (sa->last_res_packet_data) <= sizeof (*ike))
	return ~0;
      u32 slen = clib_net_to_host_u32 (tmp->length);
      if (!ike_hdr_is_response (tmp) || tmp->msgid != ike->msgid ||
	  tmp->exchange != ike->exchange || slen != vec_len (sa->last_res_packet_data))
	return ~0;
      sa->stats.n_retransmit++;
      ike->ispi = tmp->ispi;
      ike->rspi = tmp->rspi;
      ike->nextpayload = tmp->nextpayload;
      ike->version = tmp->version;
      ike->exchange = tmp->exchange;
      ike->flags = tmp->flags;
      ike->msgid = tmp->msgid;
      ike->length = tmp->length;
      clib_memcpy_fast (ike->payload, tmp->payload, slen - sizeof (*ike));
      if (ip_addr_version (&sa->raddr) == AF_IP4)
      log_debug ("IKE retransmit msgid %d from %U to %U", msg_id, format_ip4_address,
		 &ip_addr_v4 (&sa->raddr), format_ip4_address, &ip_addr_v4 (&sa->iaddr));
      else
      log_debug ("IKE retransmit msgid %d from %U to %U", msg_id, format_ip6_address,
		 &ip_addr_v6 (&sa->raddr), format_ip6_address, &ip_addr_v6 (&sa->iaddr));
      return slen;
    }

  /* old req ignore */
  if (ip_addr_version (&sa->raddr) == AF_IP4)
    log_debug ("IKE req ignore msgid %d from %U to %U", msg_id, format_ip4_address,
	       &ip_addr_v4 (&sa->raddr), format_ip4_address, &ip_addr_v4 (&sa->iaddr));
  else
    log_debug ("IKE req ignore msgid %d from %U to %U", msg_id, format_ip6_address,
	       &ip_addr_v6 (&sa->raddr), format_ip6_address, &ip_addr_v6 (&sa->iaddr));
  return ~0;
}

static void
ikev2_init_sa (vlib_main_t * vm, ikev2_sa_t * sa)
{
  ikev2_main_t *km = &ikev2_main;
  sa->liveness_period_check = vlib_time_now (vm) + km->liveness_period;
  sa->profile_index = ~0;
}

static void
ikev2_del_sa_init_from_main (u64 * ispi)
{
  ikev2_main_t *km = &ikev2_main;
  uword *p = hash_get (km->sa_by_ispi, *ispi);
  if (p)
    {
      ikev2_sa_t *sai = pool_elt_at_index (km->sais, p[0]);
      hash_unset (km->sa_by_ispi, sai->ispi);
      ikev2_sa_free_all_vec (sai);
      pool_put (km->sais, sai);
    }
}

static void
ikev2_del_sa_init (u64 ispi)
{
  vlib_rpc_call_main_thread (ikev2_del_sa_init_from_main, (u8 *) &ispi, sizeof (ispi));
}

static void
ikev2_rewrite_v6_addrs (ikev2_sa_t *sa, ip6_header_t *ih)
{
  if (sa->is_initiator)
    {
      ip_address_copy_addr (&ih->dst_address, &sa->raddr);
      ip_address_copy_addr (&ih->src_address, &sa->iaddr);
    }
  else
    {
      ip_address_copy_addr (&ih->dst_address, &sa->iaddr);
      ip_address_copy_addr (&ih->src_address, &sa->raddr);
    }
}

static void
ikev2_rewrite_v4_addrs (ikev2_sa_t *sa, ip4_header_t *ih)
{
  if (sa->is_initiator)
    {
      ip_address_copy_addr (&ih->dst_address, &sa->raddr);
      ip_address_copy_addr (&ih->src_address, &sa->iaddr);
    }
  else
    {
      ip_address_copy_addr (&ih->dst_address, &sa->iaddr);
      ip_address_copy_addr (&ih->src_address, &sa->raddr);
    }
}

static void
ikev2_set_ip_address (ikev2_sa_t *sa, const void *iaddr, const void *raddr,
		      const ip_address_family_t af)
{
  ip_address_set (&sa->raddr, raddr, af);
  ip_address_set (&sa->iaddr, iaddr, af);
}

static void
ikev2_generate_sa_init_data_and_log (ikev2_sa_t * sa)
{
  ikev2_generate_sa_error_t rc = ikev2_generate_sa_init_data (sa);

  if (PREDICT_TRUE (rc == IKEV2_GENERATE_SA_INIT_OK))
    return;

  if (rc == IKEV2_GENERATE_SA_INIT_ERR_NO_DH)
    log_err (IKEV2_GENERATE_SA_INIT_OK_ERR_NO_DH_STR);
  else if (rc == IKEV2_GENERATE_SA_INIT_ERR_UNSUPPORTED_DH)
    log_err (IKEV2_GENERATE_SA_INIT_OK_ERR_UNSUPP_STR);
}

static void
ikev2_update_stats (vlib_main_t *vm, u32 node_index, ikev2_stats_t *s)
{
  vlib_node_increment_counter (vm, node_index, IKEV2_ERROR_KEEPALIVE,
			       s->n_keepalives);
  vlib_node_increment_counter (vm, node_index, IKEV2_ERROR_REKEY_REQ,
			       s->n_rekey_req);
  vlib_node_increment_counter (vm, node_index, IKEV2_ERROR_INIT_SA_REQ,
			       s->n_sa_init_req);
  vlib_node_increment_counter (vm, node_index, IKEV2_ERROR_IKE_AUTH_REQ,
			       s->n_sa_auth_req);
}

static_always_inline int
ikev2_encr_is_aead (ikev2_transform_encr_type_t encr_type)
{
  return encr_type == IKEV2_TRANSFORM_ENCR_TYPE_AES_GCM_16 ||
	 encr_type == IKEV2_TRANSFORM_ENCR_TYPE_CHACHA20_POLY1305;
}

static uword
ikev2_node_internal (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, u32 fq_index,
		     u8 is_ip4, u8 natt)
{
  u32 n_left = frame->n_vectors, *from;
  u32 n_enq;
  ikev2_main_t *km = &ikev2_main;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  ikev2_stats_t _stats, *stats = &_stats;
  int res;

  /* no NAT traversal for ip6 */
  ASSERT (!natt || is_ip4);

  if (PREDICT_FALSE (vm->thread_index != 0))
    {
      n_enq = vlib_buffer_enqueue_to_single_thread (
	vm, node, fq_index, vlib_frame_vector_args (frame), 0, frame->n_vectors);
      vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_HANDOFF, n_enq);
      if (PREDICT_FALSE (n_enq < frame->n_vectors))
      vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_HANDOFF_CONGESTION_DROP,
				   frame->n_vectors - n_enq);
      return n_enq;
    }

  clib_memset_u16 (stats, 0, sizeof (stats[0]) / sizeof (u16));
  from = vlib_frame_vector_args (frame);
  vlib_get_buffers (vm, from, bufs, n_left);
  b = bufs;

  while (n_left > 0)
    {
      vlib_buffer_t *b0 = b[0];
      next[0] = is_ip4 ? IKEV2_NEXT_IP4_ERROR_DROP
	: IKEV2_NEXT_IP6_ERROR_DROP;
      ip4_header_t *ip40 = 0;
      ip6_header_t *ip60 = 0;
      udp_header_t *udp0;
      ike_header_t *ike0;
      ikev2_sa_t *sa0 = 0;
      ikev2_sa_t sa;		/* temporary store for SA */
      u32 rlen, slen = 0, msg_room;
      int ip_hdr_sz = 0;
      int is_req = 0;
      if (natt)
	{
	  u8 *ptr = vlib_buffer_get_current (b0);
	  ip40 = (ip4_header_t *) ptr;
	  ptr += sizeof (*ip40);
	  udp0 = (udp_header_t *) ptr;
	  ptr += sizeof (*udp0);
	  ike0 = (ike_header_t *) ptr;
	  ip_hdr_sz = sizeof (*ip40);
	}
      else
	{
	  u8 *ipx_hdr = b0->data + vnet_buffer (b0)->l3_hdr_offset;
	  ike0 = vlib_buffer_get_current (b0);
	  vlib_buffer_advance (b0, -sizeof (*udp0));
	  udp0 = vlib_buffer_get_current (b0);

	  if (is_ip4)
	    {
	      ip40 = (ip4_header_t *) ipx_hdr;
	      ip_hdr_sz = sizeof (*ip40);
	    }
	  else
	    {
	      ip60 = (ip6_header_t *) ipx_hdr;
	      ip_hdr_sz = sizeof (*ip60);
	    }
	  vlib_buffer_advance (b0, -ip_hdr_sz);
	}

      /* The message is processed and answered in a linear copy: a
	 reassembled packet is a chain of buffers, and the response may not
	 fit the buffer of the request. */
      rlen = ikev2_linearize (vm, b0, is_ip4 ? (void *) ip40 : (void *) ip60, ip_hdr_sz, udp0);
      if (~0 == rlen)
	{
	  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_BAD_LENGTH, 1);
	  goto dispatch0;
	}
      if (is_ip4)
	ip40 = (ip4_header_t *) km->msg;
      else
	ip60 = (ip6_header_t *) km->msg;
      udp0 = (udp_header_t *) (km->msg + ip_hdr_sz);
      ike0 = (ike_header_t *) (udp0 + 1);

      /* check for non-esp marker */
      if (natt)
	{
	  ASSERT (*((u32 *) ike0) == 0);
	  ike0 =
	    (ike_header_t *) ((u8 *) ike0 + sizeof (ikev2_non_esp_marker));
	  rlen -= sizeof (ikev2_non_esp_marker);
	}
      msg_room = IKEV2_MSG_SPACE - ((u8 *) ike0 - km->msg) - sizeof (ikev2_non_esp_marker);

      if (clib_net_to_host_u32 (ike0->length) != rlen)
	{
	  vlib_node_increment_counter (vm, node->node_index,
				       IKEV2_ERROR_BAD_LENGTH, 1);
	  goto dispatch0;
	}

      if (ike0->version != IKE_VERSION_2)
	{
	  vlib_node_increment_counter (vm, node->node_index,
				       IKEV2_ERROR_NOT_IKEV2, 1);
	  goto dispatch0;
	}

      /* Only the manager retries a retained SA: unauthenticated packets must
	 not drive repeated cleanup under the worker barrier. */
      uword *retained = hash_get (km->sa_by_local_spi, ikev2_hdr_local_spi (ike0));
      if (retained && pool_elt_at_index (km->sas, retained[0])->state == IKEV2_STATE_DELETED)
	{
	  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_REQ_IGNORE, 1);
	  goto dispatch0;
	}

      if (ike0->exchange == IKEV2_EXCHANGE_SA_INIT)
	{
	  sa0 = &sa;
	  clib_memset (sa0, 0, sizeof (*sa0));

	  if (ike_hdr_is_initiator (ike0))
	    {
	      sa0->stats.n_sa_init_req++;
	      stats->n_sa_init_req++;
	      if (ike0->rspi == 0)
		{
		  if (is_ip4)
		    ikev2_set_ip_address (sa0, &ip40->src_address,
					  &ip40->dst_address, AF_IP4);
		  else
		    ikev2_set_ip_address (sa0, &ip60->src_address,
					  &ip60->dst_address, AF_IP6);

		  sa0->dst_port = clib_net_to_host_u16 (udp0->src_port);

		  slen =
		    ikev2_retransmit_sa_init (ike0, sa0->iaddr,
					      sa0->raddr, rlen);
		  if (slen)
		    {
		      vlib_node_increment_counter (vm, node->node_index,
						   ~0 ==
						   slen ?
						   IKEV2_ERROR_IKE_SA_INIT_IGNORE
						   :
						   IKEV2_ERROR_IKE_SA_INIT_RETRANSMIT,
						   1);
		      goto dispatch0;
		    }

		  res = ikev2_process_sa_init_req (
		    vm, sa0, ike0, udp0, rlen,
		    vnet_buffer (b0)->sw_if_index[VLIB_RX]);
		  if (!res)
		    vlib_node_increment_counter (vm, node->node_index,
						 IKEV2_ERROR_MALFORMED_PACKET,
						 1);

		  if (sa0->state == IKEV2_STATE_SA_INIT)
		    {
		      ikev2_sa_free_proposal_vector (&sa0->r_proposals);
		      sa0->r_proposals =
			ikev2_select_proposal (sa0->i_proposals,
					       IKEV2_PROTOCOL_IKE);
		      ikev2_generate_sa_init_data_and_log (sa0);
		    }

		  if (sa0->state == IKEV2_STATE_SA_INIT
		      || sa0->state == IKEV2_STATE_NOTIFY_AND_DELETE)
		    {
		      ike0->flags = IKEV2_HDR_FLAG_RESPONSE;
		      slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, stats);
		      if (~0 == slen)
			vlib_node_increment_counter (vm, node->node_index,
						     IKEV2_ERROR_NO_BUFF_SPACE,
						     1);
		    }

		  if (sa0->state == IKEV2_STATE_SA_INIT)
		    {
		      /* add SA to the pool */
		      pool_get (km->sas, sa0);
		      clib_memcpy_fast (sa0, &sa, sizeof (*sa0));
		      ikev2_init_sa (vm, sa0);
		      hash_set (km->sa_by_local_spi, sa0->rspi, sa0 - km->sas);
		    }
		  else
		    {
		      ikev2_sa_free_all_vec (sa0);
		    }
		}
	    }
	  else			//received sa_init without initiator flag
	    {
	      /* The request went to port 500 and its response comes back
		 there, RFC 7296 section 2.23. */
	      if (natt)
		{
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_RESP_IGNORE,
					       1);
		  goto dispatch0;
		}

	      if (is_ip4)
		ikev2_set_ip_address (sa0, &ip40->dst_address,
				      &ip40->src_address, AF_IP4);
	      else
		ikev2_set_ip_address (sa0, &ip60->dst_address,
				      &ip60->src_address, AF_IP6);

	      ikev2_process_sa_init_resp (vm, sa0, ike0, udp0, rlen);

	      if (sa0->state == IKEV2_STATE_SA_INIT)
		{
		  is_req = 1;
		  ike0->exchange = IKEV2_EXCHANGE_IKE_AUTH;
		  uword *p = hash_get (km->sa_by_ispi, sa0->ispi);
		  if (p)
		    {
		      ikev2_sa_t *sai = pool_elt_at_index (km->sais, p[0]);

		      if (clib_atomic_bool_cmp_and_swap (&sai->init_response_received, 0, 1))
			{
			  if (sai->ppk_mandatory && !sa0->use_ppk)
			    {
			      log_err ("PPK mandatory but responder did not send USE_PPK! ispi %lx",
				       sa0->ispi);
			      ikev2_del_sa_init (sa0->ispi);
			      ikev2_sa_free_all_vec (sa0);
			      sa0->state = IKEV2_STATE_UNKNOWN;
			      slen = ~0;
			      goto dispatch0;
			    }
			  ikev2_complete_sa_data (sa0, sai);
			  if (sa0->dh_group != IKEV2_TRANSFORM_DH_TYPE_NONE)
			    {
			      ikev2_calc_keys (sa0);
			      if (sa0->use_ppk)
				{
				  if (!sa0->ppk_mandatory)
				    {
				      sa0->sk_d_no_ppk = vec_dup (sa0->sk_d);
				      sa0->sk_pi_no_ppk = vec_dup (sa0->sk_pi);
				      sa0->sk_pr_no_ppk = vec_dup (sa0->sk_pr);
				    }
				  if (ikev2_apply_ppk_keys (sa0, sa0->ppk_secret) != 0)
				    {
				      log_err ("PPK key derivation failed! ispi %lx", sa0->ispi);
				      sa0->state = IKEV2_STATE_AUTH_FAILED;
				    }
				}
			      else if (sai->use_ppk)
				{
				  log_warn ("responder does not support PPK, continuing without "
					    "PPK, ispi %lx",
					    sa0->ispi);
				}
			      if (sa0->state == IKEV2_STATE_SA_INIT)
				ikev2_sa_auth_init (sa0);
			    }
			  if (sa0->dh_group == IKEV2_TRANSFORM_DH_TYPE_NONE ||
			      sa0->state == IKEV2_STATE_AUTH_FAILED)
			    {
			      /* ikev2_complete_dh() rejected the peer KE
				 or marked the SA as unsupported, or our
				 AUTH payload could not be computed — abort
				 instead of sending an IKE_AUTH request. */
			      ikev2_del_sa_init (sa0->ispi);
			      ikev2_sa_free_all_vec (sa0);
			      sa0->state = IKEV2_STATE_UNKNOWN;
			      slen = ~0;
			      goto dispatch0;
			    }
			  ike0->flags = IKEV2_HDR_FLAG_INITIATOR;
			  ike0->msgid = clib_net_to_host_u32 (sai->last_init_msg_id);
			  sa0->last_init_msg_id = sai->last_init_msg_id + 1;
			  slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, stats);
			  if (~0 == slen)
			    vlib_node_increment_counter (vm, node->node_index,
							 IKEV2_ERROR_NO_BUFF_SPACE, 1);
			  else
			    ikev2_keep_req (vm, sa0, ike0, slen);
			}
		      else
			{
			  /* we've already processed sa-init response */
			  sa0->state = IKEV2_STATE_UNKNOWN;
			}
		    }
		}

	      if (sa0->state == IKEV2_STATE_SA_INIT)
		{
		  /* add SA to the pool */
		  pool_get (km->sas, sa0);
		  clib_memcpy_fast (sa0, &sa, sizeof (*sa0));
		  hash_set (km->sa_by_local_spi, sa0->ispi, sa0 - km->sas);
		}
	      else
		{
		  ikev2_sa_free_all_vec (sa0);
		}
	    }
	}
      else if (ike0->exchange == IKEV2_EXCHANGE_IKE_AUTH)
	{
	  uword *p;
	  p = hash_get (km->sa_by_local_spi, ikev2_hdr_local_spi (ike0));
	  if (p)
	    {
	      sa0 = pool_elt_at_index (km->sas, p[0]);
	      slen = ikev2_retransmit_resp (sa0, ike0);
	      if (slen)
		{
		  vlib_node_increment_counter (
		    vm, node->node_index,
		    ~0 == slen ? IKEV2_ERROR_IKE_REQ_IGNORE : IKEV2_ERROR_IKE_REQ_RETRANSMIT, 1);
		  goto dispatch0;
		}

	      /* The IKE_AUTH response is processed once. A duplicate must not
		 run authentication and Child SA setup again on an IKE SA that is
		 already established or was refused. */
	      if (sa0->is_initiator && sa0->state != IKEV2_STATE_SA_INIT)
		{
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_REQ_IGNORE, 1);
		  goto dispatch0;
		}

	      if (ike_hdr_is_response (ike0) && !ikev2_is_req_response (sa0, ike0))
		{
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_RESP_IGNORE,
					       1);
		  goto dispatch0;
		}

	      sa0->dst_port = clib_net_to_host_u16 (udp0->src_port);
	      res = ikev2_process_auth_req (vm, sa0, ike0, rlen);
	      if (res && ike_hdr_is_response (ike0))
		ikev2_req_done (vm, sa0);
	      if (res)
		ikev2_sa_auth (sa0, vm);
	      else
		vlib_node_increment_counter (vm, node->node_index,
					     IKEV2_ERROR_MALFORMED_PACKET, 1);
	      if (sa0->state == IKEV2_STATE_AUTHENTICATED)
		{
		  ikev2_initial_contact_cleanup (sa0);
		  p = hash_get (km->sa_by_local_spi, ikev2_hdr_local_spi (ike0));
		  ikev2_sa_match_ts (sa0);
		  if (sa0->state != IKEV2_STATE_TS_UNACCEPTABLE &&
		      ikev2_create_tunnel_interface (vm, sa0, &sa0->childs[0], p[0], 0, 0, 0, 0, 0,
						     0))
		    sa0->state = IKEV2_STATE_NO_PROPOSAL_CHOSEN;
		}

	      if (sa0->is_initiator)
		{
		  sa0->last_msg_id = ~0;
		  ikev2_del_sa_init (sa0->ispi);
		  /* RFC 7296 section 2.21.2: a Child SA failure leaves the IKE SA
		     established. The peer accepted and installed the Child SA; when
		     it cannot be installed here, section 1.4.1 is the way to close
		     the half the peer holds instead of leaving it dangling. */
		  if (sa0->state == IKEV2_STATE_NO_PROPOSAL_CHOSEN && vec_len (sa0->childs) &&
		      sa0->childs[0].r_proposals)
		    {
		      ikev2_send_informational_delete (vm, sa0, IKEV2_PROTOCOL_ESP,
						       sa0->childs[0].i_proposals[0].spi);
		      ikev2_sa_del_child_sa (sa0, &sa0->childs[0]);
		    }
		  else if (sa0->state == IKEV2_STATE_AUTH_FAILED)
		    {
		      if (!sa0->peer_auth_failed)
			{
			  is_req = 1;
			  ike0->exchange = IKEV2_EXCHANGE_INFORMATIONAL;
			  ike0->flags = IKEV2_HDR_FLAG_INITIATOR;
			  ike0->msgid = clib_host_to_net_u32 (sa0->last_init_msg_id);
			  sa0->last_init_msg_id += 1;
			  slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, stats);
			  if (~0 == slen)
			    vlib_node_increment_counter (vm, node->node_index,
							 IKEV2_ERROR_NO_BUFF_SPACE, 1);
			}
		      else
			{
			  sa0->state = IKEV2_STATE_DELETED;
			  log_debug ("ispi %lx SA state changed to DELETED: peer auth failed",
				     sa0->ispi);
			}
		    }
		}
	      else
		{
		  sa0->stats.n_sa_auth_req++;
		  stats->n_sa_auth_req++;
		  ike0->flags = IKEV2_HDR_FLAG_RESPONSE;
		  slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, stats);
		  if (~0 == slen)
		    vlib_node_increment_counter (vm, node->node_index,
						 IKEV2_ERROR_NO_BUFF_SPACE,
						 1);
		}
	    }
	}
      else if (ike0->exchange == IKEV2_EXCHANGE_INFORMATIONAL)
	{
	  uword *p;
	  p = hash_get (km->sa_by_local_spi, ikev2_hdr_local_spi (ike0));
	  if (p)
	    {
	      sa0 = pool_elt_at_index (km->sas, p[0]);
	      slen = ikev2_retransmit_resp (sa0, ike0);
	      if (slen)
		{
		  vlib_node_increment_counter (vm, node->node_index,
					       ~0 ==
					       slen ?
					       IKEV2_ERROR_IKE_REQ_IGNORE
					       :
					       IKEV2_ERROR_IKE_REQ_RETRANSMIT,
					       1);
		  goto dispatch0;
		}

	      if (ike_hdr_is_response (ike0) && !ikev2_is_req_response (sa0, ike0))
		{
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_RESP_IGNORE,
					       1);
		  goto dispatch0;
		}

	      res = ikev2_process_informational_req (vm, sa0, ike0, rlen);
	      if (!res)
		{
		  vlib_node_increment_counter (vm, node->node_index,
					       IKEV2_ERROR_MALFORMED_PACKET,
					       1);
		  slen = ~0;
		  goto dispatch0;
		}
	      if (ike_hdr_is_response (ike0))
		{
		  ikev2_req_done (vm, sa0);
		  /* the peer deleted the old Child SA of our rekey, its inbound
		     SA goes with the next manager run */
		  if (sa0->old_child_delete_pending)
		    {
		      sa0->old_child_delete_pending = 0;
		      sa0->old_id_expiration = -1;
		    }
		}

	      if (sa0->del)
		{
		  if (sa0->del[0].protocol_id != IKEV2_PROTOCOL_IKE)
		    {
		      ikev2_delete_t *d, *tmp, *resp = 0;
		      /* Keep all Child metadata until the whole batch succeeds, so
			 a later request can still be answered with every paired
			 SPI. RFC 7296 section 1.4 requires a response to every
			 INFORMATIONAL request, so a batch that cannot be closed is
			 refused with TEMPORARY_FAILURE (section 2.25) instead of
			 silence. Child SAs released before the failure stay released. */
		      vec_foreach (d, sa0->del)
			{
			  ikev2_child_sa_t *ch_sa =
			    ikev2_sa_get_child (sa0, d->spi, d->protocol_id, !sa0->is_initiator);
			  if (ch_sa && ikev2_delete_tunnel_interface (vnet_get_main (), sa0, ch_sa))
			    {
			      vec_free (sa0->del);
			      if (ike_hdr_is_request (ike0))
				{
				  sa0->delete_failed = 1;
				  break;
				}
			      vlib_node_increment_counter (vm, node->node_index,
							   IKEV2_ERROR_IKE_REQ_IGNORE, 1);
			      slen = ~0;
			      goto dispatch0;
			    }
			}
		      vec_foreach (d, sa0->del)
		      {
			ikev2_child_sa_t *ch_sa;
			ch_sa = ikev2_sa_get_child (sa0, d->spi,
						    d->protocol_id,
						    !sa0->is_initiator);
			if (ch_sa)
			  {
			    if (ike_hdr_is_request (ike0))
			      {
				vec_add2 (resp, tmp, 1);
				tmp->protocol_id = d->protocol_id;
				tmp->spi = sa0->is_initiator ? ch_sa->i_proposals[0].spi :
							       ch_sa->r_proposals[0].spi;
			      }
			    ikev2_sa_del_child_sa (sa0, ch_sa);
			  }
		      }
		      if (ike_hdr_is_request (ike0))
			{
			  vec_free (sa0->del);
			  sa0->del = resp;
			}
		    }
		}
	      /* sa0->del is what the next INFORMATIONAL message deletes; the
		 Delete of a response is done with */
	      if (ike_hdr_is_response (ike0))
		vec_free (sa0->del);
	      if (ike_hdr_is_request (ike0))
		{
		  ike0->flags = IKEV2_HDR_FLAG_RESPONSE;
		  slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, stats);
		  if (~0 == slen)
		    vlib_node_increment_counter (vm, node->node_index,
						 IKEV2_ERROR_NO_BUFF_SPACE,
						 1);
		}
	    }
	}
      else if (ike0->exchange == IKEV2_EXCHANGE_CREATE_CHILD_SA)
	{
	  uword *p;
	  p = hash_get (km->sa_by_local_spi, ikev2_hdr_local_spi (ike0));
	  if (p)
	    {
	      sa0 = pool_elt_at_index (km->sas, p[0]);
	      /* RFC 7296 section 1.3: CREATE_CHILD_SA is only valid after the
		 initial exchanges complete. Until the peer is authenticated the
		 keys come from an unverified peer, so drop the request without
		 a response rather than process it or answer under those keys.
		 An SA whose IKE_AUTH succeeded but whose first Child SA was
		 refused (TS_UNACCEPTABLE, NO_PROPOSAL_CHOSEN) is established
		 (section 2.21.2) and its requests are still answered. */
	      if (sa0->state == IKEV2_STATE_UNKNOWN || sa0->state == IKEV2_STATE_SA_INIT ||
		  sa0->state == IKEV2_STATE_AUTH_FAILED)
		{
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_REQ_IGNORE, 1);
		  goto dispatch0;
		}
	      slen = ikev2_retransmit_resp (sa0, ike0);
	      if (slen)
		{
		  vlib_node_increment_counter (
		    vm, node->node_index,
		    ~0 == slen ? IKEV2_ERROR_IKE_REQ_IGNORE : IKEV2_ERROR_IKE_REQ_RETRANSMIT, 1);
		  goto dispatch0;
		}

	      if (ike_hdr_is_response (ike0) && !ikev2_is_req_response (sa0, ike0))
		{
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_IKE_RESP_IGNORE,
					       1);
		  goto dispatch0;
		}

	      ikev2_peer_rekey_t peer = { 0 };
	      res = ikev2_process_create_child_sa_req (vm, sa0, ike0, rlen, &peer);
	      if (!res)
		{
		  ikev2_sa_free_all_vec (&peer.keys);
		  ikev2_sa_free_proposal_vector (&peer.child.r_proposal);
		  vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_MALFORMED_PACKET,
					       1);
		  slen = ~0;
		  goto dispatch0;
		}
	      if (ike_hdr_is_response (ike0))
		ikev2_req_done (vm, sa0);
	      /* 2: an error response that is fully handled; nothing to install or send */
	      if (res == 2)
		{
		  slen = ~0;
		  goto dispatch0;
		}

	      ikev2_rekey_t *rekey =
		peer.child.protocol_id ? &peer.child : (vec_len (sa0->rekey) ? sa0->rekey : 0);
	      if (rekey)
		{
		  u8 install_failed = 0;
		  u32 old_inbound_spi = 0;
		  /* the exchange was initiated by the responder of the IKE SA, the
		     Child SA is stored relative to the initiator of the IKE SA */
		  ikev2_sa_t *exchange = vec_len (peer.keys.i_nonce) ? &peer.keys : 0;
		  if (!rekey->notify_type && rekey->protocol_id != IKEV2_PROTOCOL_IKE)
		    {
		      u32 old_local_sa_id = 0, old_remote_sa_id = 0;
		      ikev2_child_sa_t replacement = { 0 }, *child;
		      uword replace_index = 0;
		      if (peer.child.protocol_id)
			replace_index = peer.child_index;
		      else
			{
			  /* RFC 7296 section 1.3.3: REKEY_SA names the Child to
			     replace; with parallel Child SAs it is not always the
			     first one. */
			  ikev2_child_sa_t *rc =
			    ikev2_sa_get_child (sa0, rekey->ispi, IKEV2_PROTOCOL_ESP, 1);
			  if (rc)
			    replace_index = rc - sa0->childs;
			}
		      if (replace_index < vec_len (sa0->childs))
			{
			  child = &sa0->childs[replace_index];
			  old_local_sa_id = child->local_sa_id;
			  old_remote_sa_id = child->remote_sa_id;
			  if (sa0->is_initiator)
			    old_inbound_spi = child->i_proposals[0].spi;
			  else
			    old_inbound_spi = child->r_proposals[0].spi;
			}
		      replacement.r_proposals = exchange ? rekey->i_proposal : rekey->r_proposal;
		      replacement.i_proposals = exchange ? rekey->r_proposal : rekey->i_proposal;
		      replacement.tsi = exchange ? rekey->tsr : rekey->tsi;
		      replacement.tsr = exchange ? rekey->tsi : rekey->tsr;
		      replacement.use_transport_mode = rekey->use_transport_mode;
		      ikev2_state_t previous_state = sa0->state;
		      int install_rv = ikev2_create_tunnel_interface (
			vm, sa0, &replacement, p[0], replace_index, !peer.additional_child,
			rekey->kex, old_local_sa_id, old_remote_sa_id, exchange);
		      if (install_rv)
			{
			  sa0->state = previous_state;
			  ikev2_sa_free_child_sa (&replacement);
			  rekey->i_proposal = rekey->r_proposal = 0;
			  rekey->tsi = rekey->tsr = 0;
			  rekey->notify_type = IKEV2_NOTIFY_MSG_TEMPORARY_FAILURE;
			  install_failed = 1;
			}
		      else
			{
			  if (peer.additional_child || replace_index >= vec_len (sa0->childs))
			    vec_add2 (sa0->childs, child, 1);
			  else
			    {
			      child = &sa0->childs[replace_index];
			      ikev2_sa_free_child_sa (child);
			    }
			  *child = replacement;
			}
		    }
		  if (ike_hdr_is_response (ike0))
		    {
		      /* RFC 7296 section 2.21: the peer has installed its new
			 Child SA; if we could not install ours, tell it to drop
			 the new SA instead of leaving it dangling. */
		      if (install_failed)
			ikev2_send_informational_delete (vm, sa0, IKEV2_PROTOCOL_ESP, rekey->spi);
		      /* RFC 7296 section 2.8: the initiator of the rekey deletes
			 the old Child SA; its inbound SA stays until the peer
			 answers, as the peer may send on it until then */
		      else if (old_inbound_spi)
			{
			  ikev2_send_informational_delete (vm, sa0, IKEV2_PROTOCOL_ESP,
							   old_inbound_spi);
			  sa0->old_child_delete_pending = ikev2_req_pending (sa0);
			}
		      vec_free (sa0->rekey);
		    }
		  else
		    {
		      stats->n_rekey_req++;
		      sa0->stats.n_rekey_req++;
		      ike0->flags = IKEV2_HDR_FLAG_RESPONSE;
		      slen = ikev2_generate_message (
			vm, msg_room, sa0, ike0, peer.child.protocol_id ? &peer : 0, udp0, stats);
		      if (~0 == slen)
			vlib_node_increment_counter (vm, node->node_index,
						     IKEV2_ERROR_NO_BUFF_SPACE, 1);
		    }
		  ikev2_sa_free_all_vec (&peer.keys);
		}
	      else if (vec_len (sa0->new_child) > 0)
		{
		  if (!sa0->new_child[0].notify_type)
		    {
		      ikev2_child_sa_t *c;
		      vec_add2 (sa0->childs, c, 1);
		      memset (c, 0, sizeof (*c));
		      c->r_proposals = sa0->new_child[0].r_proposal;
		      c->i_proposals = sa0->new_child[0].i_proposal;
		      c->tsi = sa0->new_child[0].tsi;
		      c->tsr = sa0->new_child[0].tsr;
		      c->use_transport_mode = sa0->new_child[0].use_transport_mode;
		      ikev2_state_t previous_state = sa0->state;
		      if (ikev2_create_tunnel_interface (vm, sa0, c, p[0], c - sa0->childs, 0,
							 sa0->new_child[0].kex, 0, 0, 0))
			{
			  ikev2_sa_del_child_sa (sa0, c);
			  sa0->state = previous_state;
			  sa0->new_child[0].notify_type = IKEV2_NOTIFY_MSG_NO_ADDITIONAL_SAS;
			}
		    }
		  if (ike_hdr_is_request (ike0))
		    {
		      ike0->flags = IKEV2_HDR_FLAG_RESPONSE;
		      slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, 0);
		      if (~0 == slen)
			vlib_node_increment_counter (vm, node->node_index,
						     IKEV2_ERROR_NO_BUFF_SPACE, 1);
		    }
		}
	      else if (vec_len (sa0->sa_rekey) > 0)
		{
		  if (!sa0->sa_rekey[0].notify_type)
		    {
		      ikev2_sa_t *sar, *tmp = 0;
		      pool_get (km->sas, tmp);
		      sa0 = pool_elt_at_index (km->sas, p[0]);
		      /* swap old/new SAs to keep index and inherit IPsec SA */
		      clib_memcpy_fast (tmp, sa0, sizeof (*tmp));
		      sar = sa0;
		      sa0 = tmp;
		      hash_set (km->sa_by_local_spi, ikev2_sa_local_spi (sa0), sa0 - km->sas);
		      p = hash_get (km->sa_by_local_spi, ikev2_sa_local_spi (sa0));
		      ikev2_complete_sa_rekey (sar, sa0, &sa0->sa_rekey[0], 0);
		      hash_set (km->sa_by_local_spi, ikev2_sa_local_spi (sar), sar - km->sas);
		    }
		  if (ike_hdr_is_response (ike0))
		    {
		      vec_free (sa0->sa_rekey);
		    }
		  else
		    {
		      stats->n_rekey_req++;
		      sa0->stats.n_rekey_req++;
		      ike0->flags = IKEV2_HDR_FLAG_RESPONSE;
		      slen = ikev2_generate_message (vm, msg_room, sa0, ike0, 0, udp0, stats);
		      if (~0 == slen)
			vlib_node_increment_counter (
			  vm, node->node_index, IKEV2_ERROR_NO_BUFF_SPACE, 1);
		    }
		}
	      else if (ike_hdr_is_response (ike0) && vec_len (sa0->local_sa_rekey))
		{
		  /* RFC 7296 section 2.18: the new IKE SA takes the slot, and with
		     it the IPsec SAs, of the old one, which this side deletes; the
		     Delete goes out while the old SA still has its interface, and
		     the state it sets is only the one of the old SA */
		  ikev2_state_t state = sa0->state;
		  ikev2_sa_t *sar, *tmp;
		  ikev2_send_informational_delete (vm, sa0, IKEV2_PROTOCOL_IKE, 0);
		  pool_get (km->sas, tmp);
		  sa0 = pool_elt_at_index (km->sas, p[0]);
		  *tmp = *sa0;
		  sar = sa0;
		  sar->state = state;
		  sa0 = tmp;
		  hash_set (km->sa_by_local_spi, ikev2_sa_local_spi (sa0), sa0 - km->sas);
		  ikev2_complete_sa_rekey (sar, sa0, sa0->local_sa_rekey, 1);
		  hash_set (km->sa_by_local_spi, ikev2_sa_local_spi (sar), sar - km->sas);
		  vec_free (sa0->local_sa_rekey);
		  sa0->state = IKEV2_STATE_DELETED;
		}
	    }
	}
      else
	{
	  if (is_ip4)
	    log_warn ("IKEv2 exchange %d received from %U to %U", ike0->exchange,
		      format_ip4_address, &ip40->src_address, format_ip4_address,
		      &ip40->dst_address);
	  else
	    log_warn ("IKEv2 exchange %d received from %U to %U", ike0->exchange,
		      format_ip6_address, &ip60->src_address, format_ip6_address,
		      &ip60->dst_address);
	}

    dispatch0:
      /* if we are sending packet back, rewrite headers */
      if (slen && ~0 != slen)
	{
	  if (is_ip4)
	    {
	      next[0] = IKEV2_NEXT_IP4_LOOKUP;
	      ikev2_rewrite_v4_addrs (sa0, ip40);
	    }
	  else
	    {
	      next[0] = IKEV2_NEXT_IP6_LOOKUP;
	      ikev2_rewrite_v6_addrs (sa0, ip60);
	    }

	  if (is_req)
	    {
	      udp0->dst_port = udp0->src_port =
		clib_net_to_host_u16 (ikev2_get_port (sa0));

	      if (udp0->dst_port == clib_net_to_host_u16 (IKEV2_PORT_NATT)
		  && ikev2_natt_active (sa0))
		{
		  if (!natt)
		    slen = ikev2_insert_non_esp_marker (ike0, slen);
		}
	    }
	  else
	    {
	      if (natt)
		slen += sizeof (ikev2_non_esp_marker);

	      u16 tp = udp0->dst_port;
	      udp0->dst_port = udp0->src_port;
	      udp0->src_port = tp;
	    }

	  udp0->length = clib_host_to_net_u16 (slen + sizeof (udp_header_t));
	  udp0->checksum = 0;
	  u32 plen = slen + ip_hdr_sz + sizeof (udp_header_t);
	  if (is_ip4)
	    {
	      /* a response larger than the request is fragmented */
	      ip40->flags_and_fragment_offset = 0;
	      ip40->length = clib_host_to_net_u16 (plen);
	      ip40->checksum = ip4_header_checksum (ip40);
	    }
	  else
	    {
	      ip60->payload_length = clib_host_to_net_u16 (plen - sizeof (*ip60));
	      ikev2_udp6_checksum (vm, 0, ip60, udp0);
	    }

	  if (!ikev2_buffer_set_data (vm, b0, km->msg, plen))
	    {
	      vlib_node_increment_counter (vm, node->node_index, IKEV2_ERROR_NO_BUFF_SPACE, 1);
	      next[0] = is_ip4 ? IKEV2_NEXT_IP4_ERROR_DROP : IKEV2_NEXT_IP6_ERROR_DROP;
	    }
	}
      /* delete sa */
      if (sa0 && (sa0->state == IKEV2_STATE_DELETED ||
		  sa0->state == IKEV2_STATE_NOTIFY_AND_DELETE))
	{
	  /* the peer deleted the IKE SA of a profile we initiated; it is set
	     up again, only a local delete takes it down */
	  if (sa0->state == IKEV2_STATE_NOTIFY_AND_DELETE &&
	      ike0->exchange == IKEV2_EXCHANGE_INFORMATIONAL && ike_hdr_is_response (ike0) &&
	      sa0->profile_initiated && sa0->profile_index != ~0)
	    {
	      vec_add1 (km->reinit_profiles, sa0->profile_index);
	      vlib_process_signal_event (vm, km->mngr_node_index, 0, 0);
	    }
	  if (!ikev2_delete_all_childs (sa0))
	    ikev2_delete_sa (sa0);
	}

      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE)
			 && (b0->flags & VLIB_BUFFER_IS_TRACED)))
	{

	  ikev2_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
	  t->sw_if_index = vnet_buffer (b0)->sw_if_index[VLIB_RX];
	  t->next_index = next[0];
	}
      n_left -= 1;
      next += 1;
      b += 1;
    }

  ikev2_update_stats (vm, node->node_index, stats);
  vlib_node_increment_counter (vm, node->node_index,
			       IKEV2_ERROR_PROCESSED, frame->n_vectors);
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

static uword
ikev2_ip4 (vlib_main_t * vm, vlib_node_runtime_t * node, vlib_frame_t * frame)
{
  ikev2_main_t *km = &ikev2_main;
  return ikev2_node_internal (vm, node, frame, km->handoff_ip4_fq_index, 1 /* is_ip4 */, 0);
}

static uword
ikev2_ip4_natt (vlib_main_t *vm, vlib_node_runtime_t *node,
		vlib_frame_t *frame)
{
  ikev2_main_t *km = &ikev2_main;
  return ikev2_node_internal (vm, node, frame, km->handoff_ip4_natt_fq_index, 1 /* is_ip4 */,
			      1 /* natt */);
}

static uword
ikev2_ip6 (vlib_main_t * vm, vlib_node_runtime_t * node, vlib_frame_t * frame)
{
  ikev2_main_t *km = &ikev2_main;
  return ikev2_node_internal (vm, node, frame, km->handoff_ip6_fq_index, 0 /* is_ip4 */, 0);
}

VLIB_REGISTER_NODE (ikev2_node_ip4,static) = {
  .function = ikev2_ip4,
  .name = "ikev2-ip4",
  .vector_size = sizeof (u32),
  .format_trace = format_ikev2_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,

  .counters = ikev2_counters,

  .n_next_nodes = IKEV2_IP4_N_NEXT,
  .next_nodes = {
    [IKEV2_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [IKEV2_NEXT_IP4_ERROR_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (ikev2_node_ip4_natt,static) = {
  .function = ikev2_ip4_natt,
  .name = "ikev2-ip4-natt",
  .vector_size = sizeof (u32),
  .format_trace = format_ikev2_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,

  .counters = ikev2_counters,

  .n_next_nodes = IKEV2_IP4_N_NEXT,
  .next_nodes = {
    [IKEV2_NEXT_IP4_LOOKUP] = "ip4-lookup",
    [IKEV2_NEXT_IP4_ERROR_DROP] = "error-drop",
  },
};

VLIB_REGISTER_NODE (ikev2_node_ip6,static) = {
  .function = ikev2_ip6,
  .name = "ikev2-ip6",
  .vector_size = sizeof (u32),
  .format_trace = format_ikev2_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,

  .counters = ikev2_counters,

  .n_next_nodes = IKEV2_IP6_N_NEXT,
  .next_nodes = {
    [IKEV2_NEXT_IP6_LOOKUP] = "ip6-lookup",
    [IKEV2_NEXT_IP6_ERROR_DROP] = "error-drop",
  },
};

// set ikev2 proposals when vpp is used as initiator
static clib_error_t *
ikev2_set_initiator_proposals (vlib_main_t * vm, ikev2_sa_t * sa,
			       ikev2_transforms_set * ts,
			       ikev2_sa_proposal_t ** proposals, int is_ike)
{
  clib_error_t *r;
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_proposal_t *proposal;
  vec_add2 (*proposals, proposal, 1);
  ikev2_sa_transform_t *td;
  ikev2_sa_transform_t t;
  int error;

  /* Encryption */
  error = 1;
  vec_foreach (td, km->supported_transforms)
  {
    if (td->type == IKEV2_TRANSFORM_TYPE_ENCR
	&& td->encr_type == ts->crypto_alg
	&& td->key_len == ts->crypto_key_size / 8)
      {
	  t = *td;
	  t.attrs = 0;
	  if (t.key_len)
	    {
	      u16 attr[2];
	      attr[0] = clib_host_to_net_u16 (14 | (1 << 15));
	      attr[1] = clib_host_to_net_u16 (t.key_len << 3);
	      vec_add (t.attrs, (u8 *) attr, 4);
	    }
	  vec_add1 (proposal->transforms, t);

	  error = 0;
	  break;
      }
  }
  if (error)
    {
      r = clib_error_return (0, "Unsupported algorithm");
      return r;
    }

  if (IKEV2_TRANSFORM_INTEG_TYPE_NONE != ts->integ_alg)
    {
      /* Integrity */
      error = 1;
      vec_foreach (td, km->supported_transforms)
      {
	if (td->type == IKEV2_TRANSFORM_TYPE_INTEG
	    && td->integ_type == ts->integ_alg)
	  {
	    vec_add1 (proposal->transforms, *td);
	    error = 0;
	    break;
	  }
      }
      if (error)
	{
	log_err ("Didn't find any supported algorithm for IKEV2_TRANSFORM_TYPE_INTEG");
	r = clib_error_return (0, "Unsupported algorithm");
	return r;
	}
    }

  /* PRF */
  if (is_ike)
    {
      error = 1;
      vec_foreach (td, km->supported_transforms)
      {
	  if (td->type == IKEV2_TRANSFORM_TYPE_PRF &&
	      td->prf_type ==
		(ts->prf_alg ? ts->prf_alg : IKEV2_TRANSFORM_PRF_TYPE_PRF_HMAC_SHA2_256))
	  {
	    vec_add1 (proposal->transforms, *td);
	    error = 0;
	    break;
	  }
      }
      if (error)
	{
	  r = clib_error_return (0, "Unsupported algorithm");
	  return r;
	}
    }

  /* DH */
  if (is_ike)
    {
      error = 1;
      vec_foreach (td, km->supported_transforms)
      {
	if (td->type == IKEV2_TRANSFORM_TYPE_DH && td->dh_type == ts->dh_type)
	  {
	    vec_add1 (proposal->transforms, *td);
	    if (is_ike)
	      {
		sa->dh_group = td->dh_type;
	      }
	    error = 0;
	    break;
	  }
      }
      if (error)
	{
	  r = clib_error_return (0, "Unsupported algorithm");
	  return r;
	}
    }

  if (!is_ike)
    {
      error = 1;
      vec_foreach (td, km->supported_transforms)
      {
	if (td->type == IKEV2_TRANSFORM_TYPE_ESN)
	  {
	    vec_add1 (proposal->transforms, *td);
	    error = 0;
	  }
      }
      if (error)
	{
	  r = clib_error_return (0, "Unsupported algorithm");
	  return r;
	}
    }


  return 0;
}

static ikev2_profile_t *
ikev2_profile_index_by_name (u8 * name)
{
  ikev2_main_t *km = &ikev2_main;
  uword *p;

  p = mhash_get (&km->profile_index_by_name, name);
  if (!p)
    return 0;

  return pool_elt_at_index (km->profiles, p[0]);
}


static void
ikev2_send_ike (vlib_main_t * vm, ip_address_t * src, ip_address_t * dst,
		u32 bi0, u32 len, u16 src_port, u16 dst_port, u32 sw_if_index)
{
  ip4_header_t *ip40;
  ip6_header_t *ip60;
  udp_header_t *udp0;
  vlib_buffer_t *b0;
  vlib_frame_t *f;
  u32 *to_next;

  b0 = vlib_get_buffer (vm, bi0);
  if (!(b0->flags & VLIB_BUFFER_NEXT_PRESENT))
    b0->current_length = len;
  vlib_buffer_advance (b0, -sizeof (udp_header_t));
  udp0 = vlib_buffer_get_current (b0);
  udp0->dst_port = clib_host_to_net_u16 (dst_port);
  udp0->src_port = clib_host_to_net_u16 (src_port);
  udp0->length = clib_host_to_net_u16 (len + sizeof (udp_header_t));
  udp0->checksum = 0;

  if (ip_addr_version (dst) == AF_IP4)
    {
      vlib_buffer_advance (b0, -sizeof (ip4_header_t));
      ip40 = vlib_buffer_get_current (b0);
      ip40->ip_version_and_header_length = 0x45;
      ip40->tos = 0;
      ip40->fragment_id = 0;
      ip40->flags_and_fragment_offset = 0;
      ip40->ttl = 0xff;
      ip40->protocol = IP_PROTOCOL_UDP;
      ip40->dst_address.as_u32 = ip_addr_v4 (dst).as_u32;
      ip40->src_address.as_u32 = ip_addr_v4 (src).as_u32;
      ip40->length = clib_host_to_net_u16 (len + sizeof (ip4_header_t) + sizeof (udp_header_t));
      ip40->checksum = ip4_header_checksum (ip40);
    }
  else
    {
      vlib_buffer_advance (b0, -sizeof (ip6_header_t));
      ip60 = vlib_buffer_get_current (b0);

      ip60->ip_version_traffic_class_and_flow_label =
	clib_host_to_net_u32 (0x6 << 28);
      ip60->payload_length = clib_host_to_net_u16 (len + sizeof (udp_header_t));
      ip60->protocol = IP_PROTOCOL_UDP;
      ip60->hop_limit = 0xff;
      clib_memcpy_fast (ip60->src_address.as_u8, ip_addr_v6 (src).as_u8,
			sizeof (ip60->src_address));
      clib_memcpy_fast (ip60->dst_address.as_u8, ip_addr_v6 (dst).as_u8,
			sizeof (ip60->src_address));
      ikev2_udp6_checksum (vm, b0, ip60, udp0);
    }

  b0->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b0)->sw_if_index[VLIB_RX] = sw_if_index;
  vnet_buffer (b0)->sw_if_index[VLIB_TX] = ~0;

  u32 next_index =
    (ip_addr_version (dst) == AF_IP4) ? ip4_lookup_node.index : ip6_lookup_node.index;

  /* send the request */
  f = vlib_get_frame_to_node (vm, next_index);
  to_next = vlib_frame_vector_args (f);
  to_next[0] = bi0;
  f->n_vectors = 1;
  vlib_put_frame_to_node (vm, next_index, f);
}

static u32
ikev2_get_new_ike_header_buff (vlib_main_t *vm, vlib_buffer_t **b)
{
  u32 bi0;
  if (vlib_buffer_alloc (vm, &bi0, 1) != 1)
    {
      *b = 0;
      return 0;
    }
  *b = vlib_get_buffer (vm, bi0);
  return bi0;
}

/* A new buffer, or a chain of buffers when it does not fit one, holding the
   message, behind the non-ESP marker with NAT traversal. 0 when buffers run
   out. */
static u32
ikev2_buffer_from_data (vlib_main_t *vm, int natt, u8 *data, u32 len)
{
  ikev2_non_esp_marker marker = 0;
  vlib_buffer_t *b, *last;
  u32 bi = ikev2_get_new_ike_header_buff (vm, &b);

  if (!bi)
    return 0;

  b->current_length = 0;
  last = b;
  if (natt)
    vlib_buffer_chain_append_data_with_alloc (vm, b, &last, &marker, sizeof (marker));

  if (vlib_buffer_chain_append_data_with_alloc (vm, b, &last, data, len) != len)
    {
      vlib_buffer_free_one (vm, bi);
      return 0;
    }
  return bi;
}

/* Sends a message of this side of the IKE SA; the buffer, or the chain of
   buffers, holds len bytes of UDP payload. */
static void
ikev2_send_sa_msg (vlib_main_t *vm, ikev2_sa_t *sa, u32 bi0, u32 len)
{
  ip_address_t *src = &sa->iaddr, *dst = &sa->raddr;
  u16 dp = sa->dst_port ? sa->dst_port : ikev2_get_port (sa);

  if (!sa->is_initiator)
    {
      src = &sa->raddr;
      dst = &sa->iaddr;
    }

  ikev2_send_ike (vm, src, dst, bi0, len, ikev2_get_port (sa), dp, sa->sw_if_index);
}

/* Sends a request of this side, which is kept until its response arrives. */
static void
ikev2_send_req (vlib_main_t *vm, ikev2_sa_t *sa, u32 bi0, u32 len)
{
  ike_header_t *ike = vlib_buffer_get_current (vlib_get_buffer (vm, bi0));

  ikev2_keep_req (vm, sa, ike, len);
  if (ikev2_natt_active (sa))
    len = ikev2_insert_non_esp_marker (ike, len);
  ikev2_send_sa_msg (vm, sa, bi0, len);
}

/* Sends the outstanding request again, unchanged (RFC 7296 section 2.1). */
static void
ikev2_resend_req (vlib_main_t *vm, ikev2_sa_t *sa)
{
  int natt = ikev2_natt_active (sa);
  u32 len = vec_len (sa->req_packet_data);
  u32 bi0 = ikev2_buffer_from_data (vm, natt, sa->req_packet_data, len);

  if (!bi0)
    {
      log_err ("buffer alloc failure");
      return;
    }

  if (natt)
    len += sizeof (ikev2_non_esp_marker);
  ikev2_send_sa_msg (vm, sa, bi0, len);
}

clib_error_t *
ikev2_set_local_key (vlib_main_t * vm, u8 * file)
{
  ikev2_main_t *km = &ikev2_main;

  if (km->pkey)
    EVP_PKEY_free (km->pkey);
  km->pkey = ikev2_load_key_file (file);
  if (km->pkey == NULL)
    return clib_error_return (0, "load key '%s' failed", file);

  return 0;
}

clib_error_t *
ikev2_set_local_cert (vlib_main_t *vm, u8 *file)
{
  ikev2_main_t *km = &ikev2_main;
  u8 *der = ikev2_load_cert_der (file);

  if (!der)
    return clib_error_return (0, "load cert '%s' failed", file);

  vec_free (km->local_cert);
  km->local_cert = der;
  return 0;
}

static vnet_api_error_t
ikev2_register_udp_port (ikev2_profile_t *p, u16 port)
{
  ipsec_register_udp_port (port, 0 /* is_ip4 */);
  ipsec_register_udp_port (port, 1 /* is_ip4 */);
  p->ipsec_over_udp_port = port;
  return 0;
}

static void
ikev2_unregister_udp_port (ikev2_profile_t *p)
{
  if (p->ipsec_over_udp_port == IPSEC_UDP_PORT_NONE)
    return;

  ipsec_unregister_udp_port (p->ipsec_over_udp_port, 0 /* is_ip4 */);
  ipsec_unregister_udp_port (p->ipsec_over_udp_port, 1 /* is_ip4 */);
  p->ipsec_over_udp_port = IPSEC_UDP_PORT_NONE;
}

static int
ikev2_initiate_delete_ike_sa_internal (vlib_main_t *vm, ikev2_sa_t *sa, u8 send_notification)
{
  ikev2_main_t *km = &ikev2_main;
  ip_address_t *src, *dst;
  vlib_buffer_t *b0;
  int rv;

  /* Create the Initiator notification for IKE SA removal */
  ike_header_t *ike0;
  u32 bi0 = 0;
  int len;

  /* A retained SA has already tried to notify: only retry its cleanup. */
  if (sa->state == IKEV2_STATE_DELETED)
    goto delete_sa;

  vec_resize (sa->del, 1);
  sa->del->protocol_id = IKEV2_PROTOCOL_IKE;
  sa->del->spi = sa->ispi;

  if (send_notification)
    {
      bi0 = ikev2_get_new_ike_header_buff (vm, &b0);
      if (!bi0)
	{
	  log_err ("buffer alloc failure");
	  goto delete_sa;
	}

      ike0 = vlib_buffer_get_current (b0);
      ike0->exchange = IKEV2_EXCHANGE_INFORMATIONAL;
      ike0->ispi = clib_host_to_net_u64 (sa->ispi);
      ike0->rspi = clib_host_to_net_u64 (sa->rspi);
      ike0->flags = 0;
      ike0->msgid = clib_host_to_net_u32 (sa->last_init_msg_id);
      sa->last_init_msg_id += 1;
      len = ikev2_generate_message (vm, ikev2_buffer_room (vm), sa, ike0, 0, 0, 0);
      if (~0 == len)
	{
	  vlib_buffer_free (vm, &bi0, 1);
	  goto delete_sa;
	}

      if (ikev2_natt_active (sa))
	len = ikev2_insert_non_esp_marker (ike0, len);

      if (sa->is_initiator)
	{
	  src = &sa->iaddr;
	  dst = &sa->raddr;
	}
      else
	{
	  dst = &sa->iaddr;
	  src = &sa->raddr;
	}

      ikev2_send_ike (vm, src, dst, bi0, len,
		      ikev2_get_port (sa), sa->dst_port, 0);
    }

delete_sa:
  /* delete local SA */
  rv = ikev2_delete_all_childs (sa);
  if (rv)
    return rv;

  u64 spi = ikev2_sa_local_spi (sa);
  ikev2_sa_free_all_vec (sa);
  uword *p = hash_get (km->sa_by_local_spi, spi);
  if (p)
    {
      hash_unset (km->sa_by_local_spi, spi);
      pool_put (km->sas, sa);
    }
  return 0;
}

static void
ikev2_cleanup_profile_sessions (ikev2_main_t * km, ikev2_profile_t * p)
{
  ikev2_sa_t *sa;
  u32 pi = p - km->profiles;
  u32 *sai;
  u32 *del_sai = 0;

  pool_foreach (sa, km->sais)  {
    if (pi == sa->profile_index)
      vec_add1 (del_sai, sa - km->sais);
  }

  vec_foreach (sai, del_sai)
  {
    sa = pool_elt_at_index (km->sais, sai[0]);
    ikev2_sa_free_all_vec (sa);
    hash_unset (km->sa_by_ispi, sa->ispi);
    pool_put (km->sais, sa);
  }
  vec_reset_length (del_sai);

  pool_foreach (sa, km->sas)
  {
    if (sa->profile_index != ~0 && pi == sa->profile_index)
      vec_add1 (del_sai, sa - km->sas);
  }

  vec_foreach (sai, del_sai)
  {
    sa = pool_elt_at_index (km->sas, sai[0]);
    /* The profile is freed next: a retained SA must not keep its index. */
    if (ikev2_initiate_delete_ike_sa_internal (vlib_get_main (), sa, 1))
      sa->profile_index = ~0;
  }

  vec_free (del_sai);
}

static void
ikev2_profile_responder_free (ikev2_responder_t *r)
{
  vec_free (r->hostname);
}

static void
ikev2_profile_free (ikev2_profile_t * p)
{
  vec_free (p->name);

  vec_free (p->auth.data);
  if (p->auth.key)
    EVP_PKEY_free (p->auth.key);
  X509_STORE_free (p->ca_store);

  vec_free (p->ppk.id);
  ikev2_vec_zero_free (&p->ppk.secret);

  ikev2_profile_responder_free (&p->responder);

  vec_free (p->loc_id.data);
  vec_free (p->rem_id.data);
}

static void
ikev2_bind (vlib_main_t *vm, ikev2_main_t *km)
{
  if (0 == km->bind_refcount)
    {
      udp_register_dst_port (vm, IKEV2_PORT, ikev2_node_ip4.index, 1);
      udp_register_dst_port (vm, IKEV2_PORT, ikev2_node_ip6.index, 0);
      udp_register_dst_port (vm, IKEV2_PORT_NATT, ikev2_node_ip4.index, 1);
      udp_register_dst_port (vm, IKEV2_PORT_NATT, ikev2_node_ip6.index, 0);

      vlib_punt_register (km->punt_hdl,
			  ipsec_punt_reason[IPSEC_PUNT_IP4_SPI_UDP_0],
			  "ikev2-ip4-natt");
    }

  km->bind_refcount++;
}

static void
ikev2_unbind (vlib_main_t *vm, ikev2_main_t *km)
{
  km->bind_refcount--;
  if (0 == km->bind_refcount)
    {
      vlib_punt_unregister (km->punt_hdl,
			    ipsec_punt_reason[IPSEC_PUNT_IP4_SPI_UDP_0],
			    "ikev2-ip4-natt");

      udp_unregister_dst_port (vm, IKEV2_PORT_NATT, 0);
      udp_unregister_dst_port (vm, IKEV2_PORT_NATT, 1);
      udp_unregister_dst_port (vm, IKEV2_PORT, 0);
      udp_unregister_dst_port (vm, IKEV2_PORT, 1);
    }
}

static void ikev2_lazy_init (ikev2_main_t *km);

clib_error_t *
ikev2_add_del_profile (vlib_main_t * vm, u8 * name, int is_add)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p;

  ikev2_lazy_init (km);

  if (is_add)
    {
      if (ikev2_profile_index_by_name (name))
	return clib_error_return (0, "policy %v already exists", name);

      pool_get (km->profiles, p);
      clib_memset (p, 0, sizeof (*p));
      p->name = vec_dup (name);
      p->ipsec_over_udp_port = IPSEC_UDP_PORT_NONE;
      p->responder.sw_if_index = ~0;
      p->tun_itf = ~0;
      p->table_id = ~0;
      uword index = p - km->profiles;
      mhash_set_mem (&km->profile_index_by_name, name, &index, 0);

      ikev2_bind (vm, km);
    }
  else
    {
      p = ikev2_profile_index_by_name (name);
      if (!p)
	return clib_error_return (0, "policy %v does not exists", name);

      ikev2_unbind (vm, km);

      ikev2_unregister_udp_port (p);
      ikev2_cleanup_profile_sessions (km, p);

      ikev2_profile_free (p);
      pool_put (km->profiles, p);
      mhash_unset (&km->profile_index_by_name, name, 0);
    }
  return 0;
}

clib_error_t *
ikev2_set_profile_auth (vlib_main_t * vm, u8 * name, u8 auth_method,
			u8 * auth_data, u8 data_hex_format)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  if (p->auth.key)
    EVP_PKEY_free (p->auth.key);
  vec_free (p->auth.data);
  X509_STORE_free (p->ca_store);
  p->ca_store = 0;

  p->auth.method = auth_method;
  p->auth.data = vec_dup (auth_data);
  p->auth.hex = data_hex_format;

  if (ikev2_auth_method_is_signature (auth_method))
    {
      vec_add1 (p->auth.data, 0);
      p->auth.key = ikev2_load_cert_file (p->auth.data);
      if (p->auth.key == NULL)
	return clib_error_return (0, "load cert '%s' failed", p->auth.data);
    }

  return 0;
}

clib_error_t *
ikev2_set_profile_ppk (vlib_main_t *vm, u8 *name, u8 is_set, u8 id_type, u8 *id, u8 *secret,
		       u8 secret_hex, u8 mandatory)
{
  ASSERT (vlib_get_thread_index () == 0);
  ASSERT (vlib_worker_thread_barrier_held ());
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);

  if (!p)
    return clib_error_return (0, "unknown profile %v", name);

  if (!is_set)
    {
      p->ppk.enabled = 0;
      p->ppk.mandatory = 0;
      p->ppk.id_type = 0;
      p->ppk.hex = 0;
      vec_free (p->ppk.id);
      ikev2_vec_zero_free (&p->ppk.secret);
      return 0;
    }

  if (id_type != IKEV2_PPK_ID_TYPE_OPAQUE && id_type != IKEV2_PPK_ID_TYPE_FIXED)
    return clib_error_return (0, "invalid PPK ID type %u", id_type);

  if (vec_len (id) == 0 || vec_len (id) > 256)
    return clib_error_return (0, "invalid PPK ID length %u", vec_len (id));

  if (vec_len (secret) == 0)
    return clib_error_return (0, "PPK secret cannot be empty");

  vec_free (p->ppk.id);
  ikev2_vec_zero_free (&p->ppk.secret);

  p->ppk.enabled = 1;
  p->ppk.mandatory = mandatory ? 1 : 0;
  p->ppk.id_type = id_type;
  p->ppk.hex = secret_hex ? 1 : 0;
  p->ppk.id = vec_dup (id);
  p->ppk.secret = vec_dup (secret);

  return 0;
}

clib_error_t *
ikev2_set_profile_auth_ca (vlib_main_t *vm, u8 *name, u8 auth_method, u8 *ca_file)
{
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);
  X509_STORE *store;

  if (!p)
    return clib_error_return (0, "unknown profile %v", name);

  if (!ikev2_auth_method_is_signature (auth_method))
    return clib_error_return (0, "a CA verifies signatures only");

  store = ikev2_load_ca_file (ca_file);
  if (!store)
    return clib_error_return (0, "load CA '%s' failed", ca_file);

  if (p->auth.key)
    EVP_PKEY_free (p->auth.key);
  vec_free (p->auth.data);
  X509_STORE_free (p->ca_store);

  p->auth.method = auth_method;
  p->auth.data = format (0, "%s%c", ca_file, 0);
  p->auth.hex = 0;
  p->auth.key = 0;
  p->ca_store = store;
  return 0;
}

static int
ikev2_is_id_supported (u8 id_type)
{
  return (id_type == IKEV2_ID_TYPE_ID_IPV4_ADDR ||
	  id_type == IKEV2_ID_TYPE_ID_IPV6_ADDR ||
	  id_type == IKEV2_ID_TYPE_ID_RFC822_ADDR ||
	  id_type == IKEV2_ID_TYPE_ID_FQDN);
}

clib_error_t *
ikev2_set_profile_id (vlib_main_t * vm, u8 * name, u8 id_type, u8 * data,
		      int is_local)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  if (!ikev2_is_id_supported (id_type))
    {
      r = clib_error_return (0, "unsupported identity type %U",
			     format_ikev2_id_type, id_type);
      return r;
    }

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  if (is_local)
    {
      vec_free (p->loc_id.data);
      p->loc_id.type = id_type;
      p->loc_id.data = vec_dup (data);
    }
  else
    {
      vec_free (p->rem_id.data);
      p->rem_id.type = id_type;
      p->rem_id.data = vec_dup (data);
    }

  return 0;
}

static void
ikev2_set_ts_type (ikev2_ts_t *ts, const ip_address_t *addr)
{
  if (ip_addr_version (addr) == AF_IP4)
    ts->ts_type = TS_IPV4_ADDR_RANGE;
  else
    ts->ts_type = TS_IPV6_ADDR_RANGE;
}

static void
ikev2_set_ts_addrs (ikev2_ts_t *ts, const ip_address_t *start,
		    const ip_address_t *end)
{
  ip_address_copy (&ts->start_addr, start);
  ip_address_copy (&ts->end_addr, end);
}

clib_error_t *
ikev2_set_profile_ts (vlib_main_t * vm, u8 * name, u8 protocol_id,
		      u16 start_port, u16 end_port, ip_address_t start_addr,
		      ip_address_t end_addr, int is_local)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  if (ip_addr_version (&start_addr) != ip_addr_version (&end_addr))
    return clib_error_return (0, "IP address version mismatch!");

  if (is_local)
    {
      ikev2_set_ts_addrs (&p->loc_ts, &start_addr, &end_addr);
      p->loc_ts.start_port = start_port;
      p->loc_ts.end_port = end_port;
      p->loc_ts.protocol_id = protocol_id;
      ikev2_set_ts_type (&p->loc_ts, &start_addr);
    }
  else
    {
      ikev2_set_ts_addrs (&p->rem_ts, &start_addr, &end_addr);
      p->rem_ts.start_port = start_port;
      p->rem_ts.end_port = end_port;
      p->rem_ts.protocol_id = protocol_id;
      ikev2_set_ts_type (&p->rem_ts, &start_addr);
    }

  return 0;
}

clib_error_t *
ikev2_set_profile_responder_hostname (vlib_main_t *vm, u8 *name, u8 *hostname,
				      u32 sw_if_index)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  p->responder.is_resolved = 0;
  p->responder.sw_if_index = sw_if_index;
  p->responder.hostname = vec_dup (hostname);

  return 0;
}

clib_error_t *
ikev2_set_profile_responder (vlib_main_t * vm, u8 * name,
			     u32 sw_if_index, ip_address_t addr)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  p->responder.is_resolved = 1;
  p->responder.sw_if_index = sw_if_index;
  ip_address_copy (&p->responder.addr, &addr);

  return 0;
}

clib_error_t *
ikev2_set_profile_ike_transforms (vlib_main_t *vm, u8 *name, ikev2_transform_encr_type_t crypto_alg,
				  ikev2_transform_integ_type_t integ_alg,
				  ikev2_transform_prf_type_t prf_alg,
				  ikev2_transform_dh_type_t dh_type, u32 crypto_key_size)
{
  ikev2_profile_t *p;

  p = ikev2_profile_index_by_name (name);
  if (!p)
    return clib_error_return (0, "unknown profile %v", name);

  if ((IKEV2_TRANSFORM_INTEG_TYPE_NONE != integ_alg) + ikev2_encr_is_aead (crypto_alg) != 1)
    return clib_error_return (0, "invalid cipher + integrity algorithm");

  if (crypto_alg == IKEV2_TRANSFORM_ENCR_TYPE_AES_CTR)
    return clib_error_return (0, "AES-CTR is not supported for IKE SAs");

  if (integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_128_GMAC ||
      integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_192_GMAC ||
      integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_256_GMAC)
    return clib_error_return (0, "AES-GMAC is not supported for IKE SAs");

  p->ike_ts.crypto_alg = crypto_alg;
  p->ike_ts.integ_alg = integ_alg;
  p->ike_ts.prf_alg = prf_alg;
  p->ike_ts.dh_type = dh_type;
  p->ike_ts.crypto_key_size = crypto_key_size;
  return 0;
}

clib_error_t *
ikev2_set_profile_esp_transforms (vlib_main_t * vm, u8 * name,
				  ikev2_transform_encr_type_t crypto_alg,
				  ikev2_transform_integ_type_t integ_alg,
				  u32 crypto_key_size)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  if ((integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_128_GMAC ||
       integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_192_GMAC ||
       integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_256_GMAC) &&
      crypto_alg != IKEV2_TRANSFORM_ENCR_TYPE_NULL)
    return clib_error_return (0, "AES-GMAC requires null encryption");

  if (integ_alg == IKEV2_TRANSFORM_INTEG_TYPE_AUTH_AES_CMAC_96)
    return clib_error_return (0, "AES-CMAC-96 is not supported for ESP SAs");

  p->esp_ts.crypto_alg = crypto_alg;
  p->esp_ts.integ_alg = integ_alg;
  p->esp_ts.crypto_key_size = crypto_key_size;
  return 0;
}

clib_error_t *
ikev2_set_profile_tunnel_interface (vlib_main_t * vm,
				    u8 * name, u32 sw_if_index)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  p->tun_itf = sw_if_index;

  return 0;
}

vnet_api_error_t
ikev2_set_profile_ipsec_udp_port (vlib_main_t * vm, u8 * name, u16 port,
				  u8 is_set)
{
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);
  vnet_api_error_t rv = 0;

  if (!p)
    return VNET_API_ERROR_INVALID_VALUE;

  if (is_set)
    {
      if (p->ipsec_over_udp_port != IPSEC_UDP_PORT_NONE)
	return VNET_API_ERROR_VALUE_EXIST;

      rv = ikev2_register_udp_port (p, port);
    }
  else
    {
      if (p->ipsec_over_udp_port == IPSEC_UDP_PORT_NONE)
	return VNET_API_ERROR_INVALID_VALUE;

      ikev2_unregister_udp_port (p);
    }
  return rv;
}

clib_error_t *
ikev2_set_profile_table (vlib_main_t *vm, u8 *name, u32 table_id)
{
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);

  if (!p)
    return clib_error_return (0, "unknown profile %v", name);

  p->table_id = table_id;
  return 0;
}

clib_error_t *
ikev2_set_profile_udp_encap (vlib_main_t * vm, u8 * name)
{
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);
  clib_error_t *r;

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  p->udp_encap = 1;
  return 0;
}

clib_error_t *
ikev2_set_profile_sa_lifetime (vlib_main_t * vm, u8 * name,
			       u64 lifetime, u32 jitter, u32 handover,
			       u64 maxdata)
{
  ikev2_profile_t *p;
  clib_error_t *r;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  p->lifetime = lifetime;
  p->lifetime_jitter = jitter;
  p->handover = handover;
  p->lifetime_maxdata = maxdata;
  return 0;
}

clib_error_t *
ikev2_set_profile_ike_lifetime (u8 *name, u64 lifetime, u32 jitter)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);
  ikev2_sa_t *sa;

  if (!p)
    return clib_error_return (0, "unknown profile %v", name);

  p->ike_lifetime = lifetime;
  p->ike_lifetime_jitter = jitter;

  /* the SAs of the profile take the new lifetime */
  pool_foreach (sa, km->sas)
    if (sa->profile_index == p - km->profiles)
      sa->ike_rekey_time = 0;

  return 0;
}

clib_error_t *
ikev2_set_profile_anti_replay_window (u8 *name, u32 window_size)
{
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);

  if (!p)
    return clib_error_return (0, "unknown profile %v", name);
  if (window_size < 64 || window_size > 4096 || (window_size & (window_size - 1)))
    return clib_error_return (0, "anti-replay window must be a power of two from 64 to 4096");

  p->anti_replay_window_size = window_size;
  return 0;
}

static int
ikev2_get_if_address (u32 sw_if_index, ip_address_family_t af,
		      ip_address_t * out_addr)
{
  ip4_address_t *if_ip4;
  ip6_address_t *if_ip6;

  if (af == AF_IP4)
    {
      if_ip4 = ip4_interface_first_address (&ip4_main, sw_if_index, 0);
      if (if_ip4)
	{
	  ip_address_set (out_addr, if_ip4, AF_IP4);
	  return 1;
	}
    }
  else
    {
      if_ip6 = ip6_interface_first_address (&ip6_main, sw_if_index);
      if (if_ip6)
	{
	  ip_address_set (out_addr, if_ip6, AF_IP6);
	  return 1;
	}
    }
  return 0;
}

static clib_error_t *
ikev2_resolve_responder_hostname (vlib_main_t *vm, ikev2_responder_t *r)
{
  ikev2_main_t *km = &ikev2_main;
  dns_cache_entry_t *ep = 0;
  dns_pending_request_t _t0, *t0 = &_t0;
  dns_resolve_name_t _rn, *rn = &_rn;
  u8 *name;
  int rv;

  if (!km->dns_resolve_name_ptr)
    return clib_error_return (0, "cannot load symbols from dns plugin");

  t0->request_type = DNS_API_PENDING_NAME_TO_IP;
  /* VPP main curse: IKEv2 uses only non-NULL terminated vectors internally
   * whereas DNS resolver expects a NULL-terminated C-string */
  name = vec_dup (r->hostname);
  vec_terminate_c_string (name);
  rv = ((__typeof__ (dns_resolve_name) *) km->dns_resolve_name_ptr) (name, &ep,
								     t0, rn);
  vec_free (name);
  if (rv < 0)
    return clib_error_return (0, "dns lookup failure");

  if (ep == 0)
    return 0;

  ip_address_copy (&r->addr, &rn->address);
  r->is_resolved = 1;
  return 0;
}

clib_error_t *
ikev2_initiate_sa_init (vlib_main_t * vm, u8 * name)
{
  ikev2_profile_t *p;
  clib_error_t *r;
  ikev2_main_t *km = &ikev2_main;
  ike_header_t *ike0;
  u32 bi0 = 0;
  int len = sizeof (ike_header_t), valid_ip = 0;
  ip_address_t src_if_ip = ip_address_initializer;

  p = ikev2_profile_index_by_name (name);

  if (!p)
    {
      r = clib_error_return (0, "unknown profile %v", name);
      return r;
    }

  if (p->responder.sw_if_index == ~0 ||
      (ip_address_is_zero (&p->responder.addr) &&
       vec_len (p->responder.hostname) == 0))
    {
      r = clib_error_return (0, "responder not set for profile %v", name);
      return r;
    }

  if (!p->responder.is_resolved)
    {
      /* try to resolve using dns plugin
       * success does not mean we have resolved the name */
      r = ikev2_resolve_responder_hostname (vm, &p->responder);
      if (r)
	return r;
    }

  if (p->responder.is_resolved &&
      ikev2_get_if_address (p->responder.sw_if_index,
			    ip_addr_version (&p->responder.addr), &src_if_ip))
    {
      valid_ip = 1;
    }

  /* Prepare the SA and the IKE payload */
  ikev2_sa_t sa;
  clib_memset (&sa, 0, sizeof (ikev2_sa_t));
  ikev2_payload_chain_t *chain = 0;
  ikev2_payload_new_chain (chain);

  /* Build the IKE proposal payload */
  ikev2_sa_proposal_t *proposals = 0;
  r = ikev2_set_initiator_proposals (vm, &sa, &p->ike_ts, &proposals, 1);
  if (r)
    {
      ikev2_sa_free_proposal_vector (&proposals);
      ikev2_sa_free_all_vec (&sa);
      ikev2_payload_destroy_chain (chain);
      return r;
    }
  proposals[0].proposal_num = 1;
  proposals[0].protocol_id = IKEV2_PROTOCOL_IKE;

  /* Add and then cleanup proposal data */
  ikev2_payload_add_sa (chain, proposals, 0);
  ikev2_sa_free_proposal_vector (&proposals);

  sa.is_initiator = 1;
  sa.profile_initiated = 1;
  sa.profile_index = p - km->profiles;
  sa.state = IKEV2_STATE_SA_INIT;
  sa.tun_itf = p->tun_itf;
  sa.udp_encap = p->udp_encap;
  if (p->natt_disabled)
    sa.natt_state = IKEV2_NATT_DISABLED;
  sa.ipsec_over_udp_port = p->ipsec_over_udp_port;
  sa.is_tun_itf_set = 1;
  sa.initial_contact = 1;
  sa.dst_port = IKEV2_PORT;

  ikev2_generate_sa_error_t rc = ikev2_generate_sa_init_data (&sa);
  if (rc != IKEV2_GENERATE_SA_INIT_OK)
    {
      ikev2_sa_free_all_vec (&sa);
      ikev2_payload_destroy_chain (chain);
      return clib_error_return (0, "%U", format_ikev2_gen_sa_error, rc);
    }

  ikev2_payload_add_ke (chain, sa.dh_group, sa.i_dh_data);
  ikev2_payload_add_nonce (chain, sa.i_nonce);

  /* Build the child SA proposal */
  vec_resize (sa.childs, 1);
  r = ikev2_set_initiator_proposals (vm, &sa, &p->esp_ts, &sa.childs[0].i_proposals, 0);
  if (r)
    {
      ikev2_sa_free_all_vec (&sa);
      ikev2_payload_destroy_chain (chain);
      return r;
    }
  sa.childs[0].i_proposals[0].proposal_num = 1;
  sa.childs[0].i_proposals[0].protocol_id = IKEV2_PROTOCOL_ESP;
  RAND_bytes ((u8 *) & sa.childs[0].i_proposals[0].spi,
	      sizeof (sa.childs[0].i_proposals[0].spi));
  sa.childs[0].i_proposals[0].spi &= 0xffffffff;

  /* Add NAT detection notification messages (mandatory) */
  u8 *nat_detection_sha1 = ikev2_compute_nat_sha1 (
    clib_host_to_net_u64 (sa.ispi), clib_host_to_net_u64 (sa.rspi), &src_if_ip,
    clib_host_to_net_u16 (IKEV2_PORT));

  ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_NAT_DETECTION_SOURCE_IP,
			    nat_detection_sha1);
  vec_free (nat_detection_sha1);
  nat_detection_sha1 =
    ikev2_compute_nat_sha1 (clib_host_to_net_u64 (sa.ispi),
			    clib_host_to_net_u64 (sa.rspi),
			    &p->responder.addr,
			    clib_host_to_net_u16 (sa.dst_port));
  ikev2_payload_add_notify (chain,
			    IKEV2_NOTIFY_MSG_NAT_DETECTION_DESTINATION_IP,
			    nat_detection_sha1);
  vec_free (nat_detection_sha1);

  if (ikev2_auth_method_is_signature (p->auth.method))
    {
      u8 *sig_hashes = ikev2_sig_hashes_notify_data ();
      ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_SIGNATURE_HASH_ALGORITHMS, sig_hashes);
      vec_free (sig_hashes);
      sa.sig_hashes_sent = 1;
    }

  if (p->ppk.enabled)
    {
      ikev2_payload_add_notify (chain, IKEV2_NOTIFY_MSG_USE_PPK, 0);
      sa.use_ppk = 1;
      sa.ppk_mandatory = p->ppk.mandatory;
      sa.ppk_id_type = p->ppk.id_type;
      sa.ppk_id = vec_dup (p->ppk.id);
      sa.ppk_secret = vec_dup (p->ppk.secret);
    }

  /* the whole message is kept, for the AUTH payload and retransmission */
  len += vec_len (chain->data);
  vec_reset_length (sa.last_sa_init_req_packet_data);
  vec_validate (sa.last_sa_init_req_packet_data, len - 1);
  ike0 = (ike_header_t *) sa.last_sa_init_req_packet_data;
  ike0->nextpayload = chain->first_payload_type;
  ike0->length = clib_host_to_net_u32 (len);
  clib_memcpy_fast (ike0->payload, chain->data, vec_len (chain->data));
  ikev2_payload_destroy_chain (chain);

  ike0->version = IKE_VERSION_2;
  ike0->flags = IKEV2_HDR_FLAG_INITIATOR;
  ike0->exchange = IKEV2_EXCHANGE_SA_INIT;
  ike0->ispi = clib_host_to_net_u64 (sa.ispi);
  ike0->rspi = 0;
  ike0->msgid = 0;
  sa.last_init_msg_id += 1;

  /* add data to the SA then add it to the pool */
  ip_address_copy (&sa.iaddr, &src_if_ip);
  ip_address_copy (&sa.raddr, &p->responder.addr);
  sa.i_id.type = p->loc_id.type;
  sa.i_id.data = vec_dup (p->loc_id.data);
  sa.r_id.type = p->rem_id.type;
  sa.r_id.data = vec_dup (p->rem_id.data);
  sa.i_auth.method = p->auth.method;
  sa.i_auth.hex = p->auth.hex;
  sa.i_auth.data = vec_dup (p->auth.data);
  sa.sw_if_index = p->responder.sw_if_index;
  vec_add (sa.childs[0].tsi, &p->loc_ts, 1);
  vec_add (sa.childs[0].tsr, &p->rem_ts, 1);

  ikev2_initial_contact_cleanup (&sa);

  /* add SA to the pool */
  ikev2_sa_t *sa0 = 0;
  pool_get (km->sais, sa0);
  clib_memcpy_fast (sa0, &sa, sizeof (*sa0));
  hash_set (km->sa_by_ispi, sa0->ispi, sa0 - km->sais);

  if (valid_ip)
    bi0 = ikev2_buffer_from_data (vm, 0, sa0->last_sa_init_req_packet_data, len);
  if (bi0)
    {
      ikev2_send_ike (vm, &src_if_ip, &p->responder.addr, bi0, len, IKEV2_PORT,
		      sa.dst_port, sa.sw_if_index);
      sa0->req_n_sent = 1;
      sa0->req_retransmit_time = vlib_time_now (vm) + ikev2_req_timeout (1);

      if (ip_addr_version (&p->responder.addr) == AF_IP4)
	log_debug ("ispi %lx rspi %lx IKEV2_EXCHANGE_SA_INIT sent to %U",
		   clib_host_to_net_u64 (sa0->ispi), 0ULL, format_ip4_address,
		   &ip_addr_v4 (&p->responder.addr));
      else
	log_debug ("ispi %lx rspi %lx IKEV2_EXCHANGE_SA_INIT sent to %U",
		   clib_host_to_net_u64 (sa0->ispi), 0ULL, format_ip6_address,
		   &ip_addr_v6 (&p->responder.addr));
    }

  return 0;
}

/* Send an Initiator INFORMATIONAL Delete for one SPI. Used to clean up a Child
   SA the peer installed but that we could not, which has no local Child object
   to tear down (RFC 7296 section 2.21). */
static void
ikev2_send_informational_delete (vlib_main_t *vm, ikev2_sa_t *sa, ikev2_protocol_id_t protocol_id,
				 u32 spi)
{
  ike_header_t *ike0;
  u32 bi0 = 0;
  vlib_buffer_t *b0;
  int len;

  bi0 = ikev2_get_new_ike_header_buff (vm, &b0);
  if (!bi0)
    {
      log_err ("buffer alloc failure");
      return;
    }

  ike0 = vlib_buffer_get_current (b0);
  ike0->exchange = IKEV2_EXCHANGE_INFORMATIONAL;
  ike0->ispi = clib_host_to_net_u64 (sa->ispi);
  ike0->rspi = clib_host_to_net_u64 (sa->rspi);
  ike0->flags = 0;
  vec_reset_length (sa->del);
  vec_resize (sa->del, 1);
  sa->del->protocol_id = protocol_id;
  sa->del->spi = spi;
  ike0->msgid = clib_host_to_net_u32 (sa->last_init_msg_id);
  sa->last_init_msg_id += 1;
  len = ikev2_generate_message (vm, ikev2_buffer_room (vm), sa, ike0, 0, 0, 0);
  if (~0 != len)
    ikev2_send_req (vm, sa, bi0, len);
  else
    vlib_buffer_free_one (vm, bi0);
}

static int
ikev2_delete_child_sa_internal (vlib_main_t *vm, ikev2_sa_t *sa, ikev2_child_sa_t *csa)
{
  /* Create the Initiator notification for child SA removal */
  ike_header_t *ike0;
  u32 bi0 = 0;
  vlib_buffer_t *b0;
  int len;

  bi0 = ikev2_get_new_ike_header_buff (vm, &b0);
  if (!bi0)
    {
      log_err ("buffer alloc failure");
      return VNET_API_ERROR_UNSPECIFIED;
    }

  /* Always tear down the local Child SA, even when the Delete notification
     is not sent. Leaving the Child alive after we have decided to drop it
     keeps a tunnel-protect entry pinning IPsec SA ids that the peer no
     longer knows, which breaks the next rekey. A failed teardown sends
     nothing, so a retry does not repeat the notification. */
  int rv = ikev2_delete_tunnel_interface (vnet_get_main (), sa, csa);
  if (rv)
    {
      vlib_buffer_free_one (vm, bi0);
      return rv;
    }

  ike0 = vlib_buffer_get_current (b0);
  ike0->exchange = IKEV2_EXCHANGE_INFORMATIONAL;
  ike0->ispi = clib_host_to_net_u64 (sa->ispi);
  ike0->rspi = clib_host_to_net_u64 (sa->rspi);
  ike0->flags = 0;
  vec_resize (sa->del, 1);
  sa->del->protocol_id = IKEV2_PROTOCOL_ESP;
  /* the SPI the peer sends to, RFC 7296 section 3.11 */
  sa->del->spi = sa->is_initiator ? csa->i_proposals->spi : csa->r_proposals->spi;
  ike0->msgid = clib_host_to_net_u32 (sa->last_init_msg_id);
  sa->last_init_msg_id += 1;
  len = ikev2_generate_message (vm, ikev2_buffer_room (vm), sa, ike0, 0, 0, 0);
  if (~0 != len)
    ikev2_send_req (vm, sa, bi0, len);
  else
    vlib_buffer_free_one (vm, bi0);

  ikev2_sa_del_child_sa (sa, csa);
  return 0;
}

clib_error_t *
ikev2_initiate_delete_child_sa (vlib_main_t *vm, u32 ispi)
{
  clib_error_t *r;
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *fsa = 0;
  ikev2_child_sa_t *fchild = 0;
  ikev2_sa_t *sa;

  /* Search for the child SA */
  pool_foreach (sa, km->sas)
    {
      fchild = ikev2_sa_get_child (sa, ispi, IKEV2_PROTOCOL_ESP, 1);
      if (fchild)
	{
	  fsa = sa;
	  break;
	}
    }

  if (!fchild || !fsa)
    {
      r = clib_error_return (0, "Child SA not found");
      return r;
    }

  if (ikev2_req_pending (fsa))
    return clib_error_return (0, "IKE SA has a request waiting for its response");

  int rv = ikev2_delete_child_sa_internal (vm, fsa, fchild);
  if (rv)
    return clib_error_return (0, "Child SA delete failed: %d", rv);

  return 0;
}

clib_error_t *
ikev2_initiate_delete_ike_sa (vlib_main_t * vm, u64 ispi)
{
  clib_error_t *r;
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *fsa = 0;
  ikev2_sa_t *sa;

  /* Search for the IKE SA */
  pool_foreach (sa, km->sas)
    {
      if (sa->ispi == ispi)
	{
	  fsa = sa;
	  break;
	}
    }

  if (!fsa)
    {
      r = clib_error_return (0, "IKE SA not found");
      return r;
    }

  int rv = ikev2_initiate_delete_ike_sa_internal (vm, fsa, 1);
  if (rv)
    return clib_error_return (0, "IKE SA delete failed: %d", rv);
  return 0;
}

static void
ikev2_rekey_child_sa_internal (vlib_main_t * vm, ikev2_sa_t * sa,
			       ikev2_child_sa_t * csa)
{
  /* the request of this side, in either role of the IKE SA */
  ike_header_t *ike0;
  vlib_buffer_t *b0;
  u32 bi0 = 0;
  int len;
  u8 *nonce = sa->is_initiator ? sa->i_nonce : sa->r_nonce;

  bi0 = ikev2_get_new_ike_header_buff (vm, &b0);
  if (!bi0)
    {
      log_err ("buffer alloc failure");
      return;
    }

  /* RFC 7296 section 2.10: every exchange has a fresh nonce */
  if (RAND_bytes (nonce, vec_len (nonce)) != 1)
    {
      vlib_buffer_free_one (vm, bi0);
      return;
    }

  ike0 = vlib_buffer_get_current (b0);
  ike0->version = IKE_VERSION_2;
  ike0->flags = 0;
  ike0->exchange = IKEV2_EXCHANGE_CREATE_CHILD_SA;
  ike0->ispi = clib_host_to_net_u64 (sa->ispi);
  ike0->rspi = clib_host_to_net_u64 (sa->rspi);
  ike0->msgid = clib_host_to_net_u32 (sa->last_init_msg_id);
  sa->last_init_msg_id += 1;

  ikev2_rekey_t *rekey;
  vec_reset_length (sa->rekey);
  vec_add2 (sa->rekey, rekey, 1);
  rekey->kex = 0;
  rekey->msg_id = clib_net_to_host_u32 (ike0->msgid);
  ikev2_sa_proposal_t *proposals = vec_dup (sa->is_initiator ? csa->i_proposals : csa->r_proposals);

  /* new SPI of this side */
  RAND_bytes ((u8 *) & proposals[0].spi, sizeof (proposals[0].spi));
  proposals[0].spi &= 0xffffffff;
  rekey->spi = proposals[0].spi;
  rekey->ispi = csa->i_proposals->spi;
  len = ikev2_generate_message (vm, ikev2_buffer_room (vm), sa, ike0, proposals, 0, 0);
  vec_free (proposals);
  if (~0 == len)
    {
      vlib_buffer_free_one (vm, bi0);
      return;
    }

  ikev2_send_req (vm, sa, bi0, len);
}

static int
ikev2_rekey_ike_sa_internal (vlib_main_t *vm, ikev2_sa_t *sa)
{
  /* RFC 7296 section 2.18: this side is the initiator of the new IKE SA */
  ikev2_sa_t new = { .is_initiator = 1, .dh_group = sa->dh_group };
  ikev2_sa_proposal_t *proposal;
  ikev2_sa_transform_t *t;
  ikev2_sa_rekey_t *sr;
  ike_header_t *ike0;
  vlib_buffer_t *b0;
  u32 bi0;
  int len;

  if (ikev2_generate_sa_init_data (&new) != IKEV2_GENERATE_SA_INIT_OK)
    {
      ikev2_sa_free_all_vec (&new);
      return -1;
    }

  bi0 = ikev2_get_new_ike_header_buff (vm, &b0);
  if (!bi0)
    {
      ikev2_sa_free_all_vec (&new);
      return -1;
    }

  vec_add2 (sa->local_sa_rekey, sr, 1);
  sr->dh_group = new.dh_group;
  sr->ispi = new.ispi;
  sr->i_nonce = new.i_nonce;
  sr->i_dh_data = new.i_dh_data;
  sr->dh_private_key = new.dh_private_key;
  new.i_nonce = new.i_dh_data = new.dh_private_key = 0;
  ikev2_sa_free_all_vec (&new);

  /* the suite of the IKE SA, with the SPI of this side */
  vec_add2 (sr->i_proposals, proposal, 1);
  proposal->proposal_num = 1;
  proposal->protocol_id = IKEV2_PROTOCOL_IKE;
  proposal->spi = sr->ispi;
  proposal->transforms = vec_dup (sa->r_proposals->transforms);
  vec_foreach (t, proposal->transforms)
    t->attrs = vec_dup (t->attrs);

  ike0 = vlib_buffer_get_current (b0);
  ike0->version = IKE_VERSION_2;
  ike0->flags = 0;
  ike0->exchange = IKEV2_EXCHANGE_CREATE_CHILD_SA;
  ike0->ispi = clib_host_to_net_u64 (sa->ispi);
  ike0->rspi = clib_host_to_net_u64 (sa->rspi);
  ike0->msgid = clib_host_to_net_u32 (sa->last_init_msg_id);
  sa->last_init_msg_id += 1;

  len = ikev2_generate_message (vm, ikev2_buffer_room (vm), sa, ike0, 0, 0, 0);
  if (~0 == len)
    {
      vlib_buffer_free_one (vm, bi0);
      ikev2_sa_rekey_free (sr);
      vec_free (sa->local_sa_rekey);
      return -1;
    }

  ikev2_send_req (vm, sa, bi0, len);
  return 0;
}

clib_error_t *
ikev2_initiate_rekey_ike_sa (vlib_main_t *vm, u64 ispi)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *sa;

  pool_foreach (sa, km->sas)
    {
      if (sa->ispi != ispi)
	continue;
      if (sa->state != IKEV2_STATE_AUTHENTICATED)
	return clib_error_return (0, "IKE SA is not established");
      if (ikev2_req_pending (sa))
	return clib_error_return (0, "IKE SA has a request waiting for its response");
      if (ikev2_rekey_ike_sa_internal (vm, sa))
	return clib_error_return (0, "IKE SA rekey failed");
      return 0;
    }

  return clib_error_return (0, "IKE SA not found");
}

clib_error_t *
ikev2_initiate_rekey_child_sa (vlib_main_t * vm, u32 ispi)
{
  clib_error_t *r;
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *fsa = 0;
  ikev2_child_sa_t *fchild = 0;
  ikev2_sa_t *sa;

  /* Search for the child SA */
  pool_foreach (sa, km->sas)
    {
      fchild = ikev2_sa_get_child (sa, ispi, IKEV2_PROTOCOL_ESP, 1);
      if (fchild)
	{
	  fsa = sa;
	  break;
	}
    }

  if (!fchild || !fsa)
    {
      r = clib_error_return (0, "Child SA not found");
      return r;
    }
  else
    {
      if (vec_len (fsa->childs) != 1)
	return clib_error_return (0, "Additional Child SA is pending Delete");
      /* The previous rekey still holds its old inbound SA for the grace
	 period; a second rekey would overwrite that record and leave the SA
	 locked. */
      if (fsa->old_remote_id_present)
	return clib_error_return (0, "Previous Child SA rekey is in its grace period");
      if (ikev2_req_pending (fsa))
	return clib_error_return (0, "IKE SA has a request waiting for its response");
      ikev2_rekey_child_sa_internal (vm, fsa, fchild);
    }

  return 0;
}

static int
ikev2_sa_sw_if_match (ikev2_sa_t * sa, u32 sw_if_index)
{
  return (sa->sw_if_index == sw_if_index) && sa->profile_initiated;
}

static void
ikev2_sa_del (ikev2_profile_t * p, u32 sw_if_index)
{
  u64 *ispi, *ispi_vec = 0;
  ikev2_sa_t *sa, **sap, **sa_vec = 0;
  ikev2_main_t *km = &ikev2_main;
  p->responder.sw_if_index = ~0;

  pool_foreach (sa, km->sas)
    {
      if (ikev2_sa_sw_if_match (sa, sw_if_index))
	vec_add1 (sa_vec, sa);
    }

  vec_foreach (sap, sa_vec)
    {
      /* If the delete fails the IPsec SA references are not released. The
	 interface and its index go away here, so keeping the IKE SA to retry
	 would retry on a stale index; drop it. */
      if (ikev2_initiate_delete_ike_sa_internal (vlib_get_main (), *sap, 0))
	ikev2_delete_sa (*sap);
    }
  vec_free (sa_vec);

  pool_foreach (sa, km->sais)  {
    if (ikev2_sa_sw_if_match (sa, sw_if_index))
      vec_add1 (ispi_vec, sa->ispi);
  }

  vec_foreach (ispi, ispi_vec)
  {
    ikev2_del_sa_init_from_main (ispi);
  }

  vec_free (ispi_vec);
}

static clib_error_t *
ikev2_sw_interface_add_del (vnet_main_t * vnm, u32 sw_if_index, u32 is_add)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p;
  ikev2_sa_t *sa, **sap, **sa_vec = 0;
  u64 *ispi, *ispi_vec = 0;

  if (is_add)
    return 0;

  pool_foreach (p, km->profiles)
    {
      if (p->responder.sw_if_index == sw_if_index)
	ikev2_sa_del (p, sw_if_index);
      if (p->tun_itf == sw_if_index)
	p->tun_itf = ~0;
    }

  /* the index of a deleted tunnel interface is reused by the next
     interface: delete the IKE SAs that protect it while it exists */
  pool_foreach (sa, km->sas)
    {
      if (sa->is_tun_itf_set && sa->tun_itf == sw_if_index)
	vec_add1 (sa_vec, sa);
    }
  vec_foreach (sap, sa_vec)
    /* As in ikev2_sa_del (): a retry would use a stale interface index. */
    if (ikev2_initiate_delete_ike_sa_internal (vlib_get_main (), *sap, 1))
      ikev2_delete_sa (*sap);
  vec_free (sa_vec);

  pool_foreach (sa, km->sais)
    {
      if (sa->is_tun_itf_set && sa->tun_itf == sw_if_index)
	vec_add1 (ispi_vec, sa->ispi);
    }
  vec_foreach (ispi, ispi_vec)
    ikev2_del_sa_init_from_main (ispi);
  vec_free (ispi_vec);

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (ikev2_sw_interface_add_del);

clib_error_t *
ikev2_init (vlib_main_t * vm)
{
  ikev2_main_t *km = &ikev2_main;

  clib_memset (km, 0, sizeof (ikev2_main_t));

  km->log_class = vlib_log_register_class ("ikev2", 0);

  km->sleep_interval = IKEV2_SLEEP_INTERVAL;

  km->liveness_period = IKEV2_LIVENESS_PERIOD_CHECK;
  km->liveness_max_retries = IKEV2_LIVENESS_RETRIES;

  km->ipip_add_tunnel_fn_ptr = vlib_get_plugin_symbol ("ipip_plugin.so", "ipip_add_tunnel");
  km->ipip_del_tunnel_fn_ptr = vlib_get_plugin_symbol ("ipip_plugin.so", "ipip_del_tunnel");
  km->ipip_tunnel_db_find_sw_if_index_fn_ptr =
    vlib_get_plugin_symbol ("ipip_plugin.so", "ipip_tunnel_db_find_sw_if_index");
  km->ipip_sw_if_index_is_tunnel_fn_ptr =
    vlib_get_plugin_symbol ("ipip_plugin.so", "ipip_sw_if_index_is_tunnel");
  if (!km->ipip_add_tunnel_fn_ptr || !km->ipip_del_tunnel_fn_ptr ||
      !km->ipip_tunnel_db_find_sw_if_index_fn_ptr || !km->ipip_sw_if_index_is_tunnel_fn_ptr)
    {
      log_err ("cannot load symbols from ipip plugin");
      return clib_error_return (0, "cannot load symbols from ipip plugin");
    }

  return 0;
}

VLIB_INIT_FUNCTION (ikev2_init) = {
  .runs_after = VLIB_INITS ("ipsec_init", "ipsec_punt_init", "ipip_init"),
};

/* Remove the inbound SA kept for a rekey grace once it expires. Runs once per
   IKE SA, not per Child, and drops only the old SA from the protection so any
   sibling Child SAs keep receiving (RFC 7296 section 2.8). */
static void
ikev2_mngr_process_del_old_remote_id (vlib_main_t *vm, ikev2_sa_t *sa)
{
  ikev2_main_t *km = &ikev2_main;
  u32 sw_if_index = sa->is_tun_itf_set ? sa->tun_itf : INDEX_INVALID;

  if (INDEX_INVALID == sw_if_index)
    {
      ip46_address_t local_ip, remote_ip;
      if (sa->is_initiator)
	{
	  local_ip = to_ip46 (ip_addr_version (&sa->iaddr), ip_addr_bytes (&sa->iaddr));
	  remote_ip = to_ip46 (ip_addr_version (&sa->raddr), ip_addr_bytes (&sa->raddr));
	}
      else
	{
	  local_ip = to_ip46 (ip_addr_version (&sa->raddr), ip_addr_bytes (&sa->raddr));
	  remote_ip = to_ip46 (ip_addr_version (&sa->iaddr), ip_addr_bytes (&sa->iaddr));
	}
      ipip_tunnel_key_t key = {
	.src = local_ip,
	.dst = remote_ip,
	.transport = IPIP_TRANSPORT_IP4,
	.fib_index = ikev2_sa_fib_index (sa),
      };
      sw_if_index = km->ipip_tunnel_db_find_sw_if_index_fn_ptr (&key);
      if (INDEX_INVALID == sw_if_index)
	return;
    }

  u32 sa_out, *sas_in = 0;
  if (ipsec_tun_protect_get_sa_ids (sw_if_index, &sa_out, &sas_in))
    return;
  for (u32 i = vec_len (sas_in); i > 0; i--)
    if (sas_in[i - 1] == sa->old_remote_id)
      vec_del1 (sas_in, i - 1);
  vlib_worker_thread_barrier_sync (vm);
  int rv = ipsec_tun_protect_update (sw_if_index, NULL, sa_out, sas_in);
  if (rv)
    vec_free (sas_in); /* update frees sas_in only on success */
  ipsec_sa_unlock_id (sa->old_remote_id);
  vlib_worker_thread_barrier_release (vm);
  if (rv)
    log_err ("removing old inbound SA 0x%x failed: %d", sa->old_remote_id, rv);
}

static u8
ikev2_mngr_process_child_sa (vlib_main_t *vm, ikev2_sa_t *sa, ikev2_child_sa_t *csa)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p = 0;
  f64 now = vlib_time_now (vm);
  u8 res = 0;

  if (sa->profile_index != ~0)
    p = pool_elt_at_index (km->profiles, sa->profile_index);

  if (sa->profile_initiated && p && csa->time_to_expiration && now > csa->time_to_expiration)
    {
      /* one request at a time: the rekey or delete waits for the response
	 to the outstanding one */
      if (ikev2_req_pending (sa))
	return res;

      if (vec_len (sa->childs) != 1)
	{
	  /* The callee logs a failure; the expired Child is retried next tick. */
	  ikev2_delete_child_sa_internal (vm, sa, csa);
	  return 1;
	}
      if (!csa->is_expired || csa->rekey_retries > 0)
	{
	  /* Wait for the previous rekey's grace period; see
	     ikev2_initiate_rekey_child_sa (). */
	  if (sa->old_remote_id_present)
	    return res;
	  ikev2_rekey_child_sa_internal (vm, sa, csa);
	  csa->time_to_expiration = now + p->handover;
	  csa->is_expired = 1;
	  if (csa->rekey_retries == 0)
	    {
	      csa->rekey_retries = 5;
	    }
	  else if (csa->rekey_retries > 0)
	    {
	      csa->rekey_retries--;
	      log_debug ("Rekeying Child SA 0x%lx, retries left %d", csa->i_proposals->spi,
			 csa->rekey_retries);
	      if (csa->rekey_retries == 0)
		{
		  csa->rekey_retries = -1;
		}
	    }
	  res |= 1;
	}
      else
	{
	  /* The rekey got no usable answer; it is no longer in progress. */
	  vec_reset_length (sa->rekey);
	  /* The callee logs a failure; the expired Child is retried next tick. */
	  ikev2_delete_child_sa_internal (vm, sa, csa);
	  res |= 1;
	  return res;
	}
    }

  return res;
}

clib_error_t *
ikev2_set_liveness_params (u32 period, u32 max_retries)
{
  ikev2_main_t *km = &ikev2_main;

  if (period == 0 || max_retries == 0)
    return clib_error_return (0, "invalid args");

  km->liveness_period = period;
  km->liveness_max_retries = max_retries;
  return 0;
}

clib_error_t *
ikev2_set_sleep_interval (f64 interval)
{
  ikev2_main_t *km = &ikev2_main;

  if (interval == 0.0)
    return clib_error_return (0, "invalid arg");

  km->sleep_interval = interval;
  return 0;
}

f64
ikev2_get_sleep_interval ()
{
  ikev2_main_t *km = &ikev2_main;
  return km->sleep_interval;
}

clib_error_t *
ikev2_profile_natt_disable (u8 * name)
{
  ikev2_profile_t *p = ikev2_profile_index_by_name (name);
  if (!p)
    return clib_error_return (0, "unknown profile %v", name);

  p->natt_disabled = 1;
  return 0;
}

static void
ikev2_mngr_process_ipsec_sa (vlib_main_t *vm, ipsec_sa_t *ipsec_sa)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_sa_t *fsa = 0;
  ikev2_profile_t *p = 0;
  ikev2_child_sa_t *fchild = 0;
  f64 now = vlib_time_now (vm);
  vlib_counter_t counts;
  ikev2_sa_t *sa;

  /* Search for the SA and child SA, the inbound SPI is the one of this side */
  pool_foreach (sa, km->sas)
    {
      fchild = ikev2_sa_get_child (sa, ipsec_sa->spi, IKEV2_PROTOCOL_ESP, sa->is_initiator);
      if (fchild)
	{
	  fsa = sa;
	  break;
	}
    }
  vlib_get_combined_counter (&ipsec_sa_counters, ipsec_sa->stat_index, &counts);

  if (fsa && fsa->profile_index != ~0 && fsa->profile_initiated)
    p = pool_elt_at_index (km->profiles, fsa->profile_index);

  if (fchild && p && p->lifetime_maxdata)
    {
      if (!fchild->is_expired && counts.bytes > p->lifetime_maxdata)
	{
	  fchild->time_to_expiration = now;
	}
    }
}

static void
ikev2_process_pending_sa_init_one (vlib_main_t *vm, ikev2_main_t *km,
				   ikev2_sa_t *sa)
{
  ikev2_profile_t *p;
  u32 bi0;
  u8 *nat_sha, *np;
  f64 now = vlib_time_now (vm);

  /* RFC 7296 section 2.1: retransmitted after a timeout, which is doubled
     with each transmission */
  if (sa->req_n_sent && now < sa->req_retransmit_time)
    return;

  p = pool_elt_at_index (km->profiles, sa->profile_index);

  if (!p->responder.is_resolved)
    {
      clib_error_t *r = ikev2_resolve_responder_hostname (vm, &p->responder);
      if (r)
	{
	  clib_error_free (r);
	  return;
	}

      if (!p->responder.is_resolved)
	return;

      ip_address_copy (&sa->raddr, &p->responder.addr);

      /* update nat detection destination hash */
      np = ikev2_find_ike_notify_payload (
	(ike_header_t *) sa->last_sa_init_req_packet_data,
	IKEV2_NOTIFY_MSG_NAT_DETECTION_DESTINATION_IP);
      if (np)
	{
	  nat_sha = ikev2_compute_nat_sha1 (
	    clib_host_to_net_u64 (sa->ispi), clib_host_to_net_u64 (sa->rspi),
	    &sa->raddr, clib_host_to_net_u16 (sa->dst_port));
	  clib_memcpy_fast (np, nat_sha, vec_len (nat_sha));
	  vec_free (nat_sha);
	}
    }

  if (ip_address_is_zero (&sa->iaddr))
    {
      if (!ikev2_get_if_address (p->responder.sw_if_index,
				 ip_addr_version (&p->responder.addr),
				 &sa->iaddr))
	return;

      /* update NAT detection payload */
      np = ikev2_find_ike_notify_payload ((ike_header_t *) sa->last_sa_init_req_packet_data,
					  IKEV2_NOTIFY_MSG_NAT_DETECTION_SOURCE_IP);
      if (np)
	{
	  nat_sha = ikev2_compute_nat_sha1 (clib_host_to_net_u64 (sa->ispi),
					    clib_host_to_net_u64 (sa->rspi), &sa->iaddr,
					    clib_host_to_net_u16 (IKEV2_PORT));
	  clib_memcpy_fast (np, nat_sha, vec_len (nat_sha));
	  vec_free (nat_sha);
	}
    }

  bi0 = ikev2_buffer_from_data (vm, 0, sa->last_sa_init_req_packet_data,
				vec_len (sa->last_sa_init_req_packet_data));
  if (!bi0)
    return;

  ikev2_send_ike (vm, &sa->iaddr, &sa->raddr, bi0, vec_len (sa->last_sa_init_req_packet_data),
		  ikev2_get_port (sa), IKEV2_PORT, sa->sw_if_index);
  if (sa->req_n_sent < 255)
    sa->req_n_sent++;
  sa->req_retransmit_time = now + ikev2_req_timeout (sa->req_n_sent);
}

static void
ikev2_process_pending_sa_init (vlib_main_t *vm, ikev2_main_t *km)
{
  u32 sai;
  u64 ispi;
  ikev2_sa_t *sa;

  hash_foreach (ispi, sai, km->sa_by_ispi,
  ({
    sa = pool_elt_at_index (km->sais, sai);
    if (sa->init_response_received)
      continue;

    ikev2_process_pending_sa_init_one (vm, km, sa);
  }));
}

static void
ikev2_send_informational_request (vlib_main_t *vm, ikev2_sa_t *sa)
{
  ike_header_t *ike0;
  vlib_buffer_t *b0;
  u32 bi0 = 0;
  int len;

  bi0 = ikev2_get_new_ike_header_buff (vm, &b0);
  if (!bi0)
    {
      log_err ("buffer alloc failure");
      return;
    }

  ike0 = vlib_buffer_get_current (b0);
  ike0->exchange = IKEV2_EXCHANGE_INFORMATIONAL;
  ike0->ispi = clib_host_to_net_u64 (sa->ispi);
  ike0->rspi = clib_host_to_net_u64 (sa->rspi);
  ike0->msgid = clib_host_to_net_u32 (sa->last_init_msg_id);
  ike0->flags = 0;
  sa->last_init_msg_id += 1;
  len = ikev2_generate_message (vm, ikev2_buffer_room (vm), sa, ike0, 0, 0, 0);
  if (~0 == len)
    {
      vlib_buffer_free_one (vm, bi0);
      return;
    }

  ikev2_send_req (vm, sa, bi0, len);
}

void
ikev2_disable_dpd (void)
{
  ikev2_main_t *km = &ikev2_main;
  km->dpd_disabled = 1;
}

/* Retransmits the outstanding request of this side, and checks the liveness
   of the peer when there is none (RFC 7296 section 2.4). Returns 1 when the
   peer is dead: it answered none of the transmissions of a request. With dead
   peer detection disabled, an unanswered request is dropped instead. */
static int
ikev2_mngr_process_req (vlib_main_t *vm, ikev2_sa_t *sa)
{
  ikev2_main_t *km = &ikev2_main;
  f64 now = vlib_time_now (vm);

  if (ikev2_req_pending (sa))
    {
      if (now < sa->req_retransmit_time)
	return 0;

      if (sa->req_n_sent >= km->liveness_max_retries)
	{
	  if (!km->dpd_disabled)
	    return 1;
	  vec_reset_length (sa->req_packet_data);
	  return 0;
	}

      sa->req_n_sent++;
      sa->req_retransmit_time = now + ikev2_req_timeout (sa->req_n_sent);
      ikev2_resend_req (vm, sa);
      return 0;
    }

  if (km->dpd_disabled || sa->state != IKEV2_STATE_AUTHENTICATED || now < sa->liveness_period_check)
    return 0;

  sa->liveness_period_check = now + km->liveness_period;
  ikev2_send_informational_request (vm, sa);
  return 0;
}

/* when an IKE SA set up from a profile with an IKE lifetime is rekeyed, 0 never */
static f64
ikev2_ike_rekey_time (vlib_main_t *vm, ikev2_sa_t *sa)
{
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p;
  f64 t;

  if (!sa->profile_initiated || sa->profile_index == ~0)
    return 0;

  p = pool_elt_at_index (km->profiles, sa->profile_index);
  if (!p->ike_lifetime)
    return 0;

  t = vlib_time_now (vm) + p->ike_lifetime;
  if (p->ike_lifetime_jitter)
    {
      u32 seed = vlib_time_now (vm) * 1e6;
      t += 1 + random_u32 (&seed) % p->ike_lifetime_jitter;
    }

  return t;
}

static uword
ikev2_mngr_process_fn (vlib_main_t * vm, vlib_node_runtime_t * rt,
		       vlib_frame_t * f)
{
  ipsec_main_t *im = &ipsec_main;
  ikev2_main_t *km = &ikev2_main;
  ikev2_profile_t *p;
  u32 *sai;

  /* lazy init will wake it up */
  vlib_process_wait_for_event (vm);

  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, km->sleep_interval);
      vlib_process_get_events (vm, NULL);

      vec_foreach (sai, km->reinit_profiles)
	{
	  if (pool_is_free_index (km->profiles, sai[0]))
	    continue;
	  p = pool_elt_at_index (km->profiles, sai[0]);
	  clib_error_t *e = ikev2_initiate_sa_init (vm, p->name);
	  if (e)
	    {
	      log_err ("%U", format_clib_error, e);
	      clib_error_free (e);
	    }
	}
      vec_reset_length (km->reinit_profiles);

      /* process ike child sas */
      ikev2_sa_t *sa;
      u32 *to_be_deleted = 0;

      pool_foreach (sa, km->sas)
	{
	  ikev2_child_sa_t *c;
	  u8 del_old_ids = 0;

	  if (sa->state == IKEV2_STATE_SA_INIT)
	    {
	      int dead;

	      /* the IKE_AUTH request of this side is retransmitted until the
		 peer is considered dead */
	      if (ikev2_req_pending (sa))
		dead = ikev2_mngr_process_req (vm, sa);
	      else if (sa->is_initiator)
		dead = vec_len (sa->childs) > 0;
	      else
		/* the IKE_AUTH request of the peer never came */
		dead = !km->dpd_disabled &&
		       vlib_time_now (vm) > sa->liveness_period_check +
					      (f64) km->liveness_period * km->liveness_max_retries;
	      if (dead)
		vec_add1 (to_be_deleted, sa - km->sas);
	      continue;
	    }
	  else if (sa->state != IKEV2_STATE_AUTHENTICATED)
	    {
	      /* Retried and logged each tick until the Child SAs are gone. */
	      if (sa->state == IKEV2_STATE_DELETED)
		vec_add1 (to_be_deleted, sa - km->sas);
	      continue;
	    }

	  if (sa->old_remote_id_present && 0 > sa->old_id_expiration)
	    {
	      sa->old_remote_id_present = 0;
	      del_old_ids = 1;
	    }
	  else if (!sa->old_child_delete_pending)
	    sa->old_id_expiration -= 1;

	  vec_foreach_backwards (c, sa->childs)
	    ikev2_mngr_process_child_sa (vm, sa, c);

	  if (del_old_ids)
	    ikev2_mngr_process_del_old_remote_id (vm, sa);

	  if (!sa->ike_rekey_time)
	    sa->ike_rekey_time = ikev2_ike_rekey_time (vm, sa);
	  else if (vlib_time_now (vm) >= sa->ike_rekey_time && !ikev2_req_pending (sa))
	    ikev2_rekey_ike_sa_internal (vm, sa);

	  if (ikev2_mngr_process_req (vm, sa))
	    vec_add1 (to_be_deleted, sa - km->sas);
	}

      vec_foreach (sai, to_be_deleted)
	{
	  sa = pool_elt_at_index (km->sas, sai[0]);
	  const u32 profile_index = sa->profile_index;
	  const int reinitiate =
	    (sa->profile_initiated && profile_index != ~0 && sa->state != IKEV2_STATE_DELETED);
	  if (!ikev2_delete_all_childs (sa))
	    {
	      ikev2_sa_free_all_vec (sa);
	      hash_unset (km->sa_by_local_spi, ikev2_sa_local_spi (sa));
	      pool_put (km->sas, sa);
	    }

	  if (reinitiate)
	    {
	      p = pool_elt_at_index (km->profiles, profile_index);
	      if (p)
		{
		  clib_error_t *e = ikev2_initiate_sa_init (vm, p->name);
		  if (e)
		    {
			  log_err ("%U", format_clib_error, e);
			  clib_error_free (e);
		    }
		}
	    }
	}
      vec_free (to_be_deleted);

      /* process ipsec sas */
      ipsec_sa_t *ipsec_sa;
      pool_foreach (ipsec_sa, im->sa_pool)
	{
	  ikev2_mngr_process_ipsec_sa (vm, ipsec_sa);
	}

      ikev2_process_pending_sa_init (vm, km);
    }
  return 0;
}

VLIB_REGISTER_NODE (ikev2_mngr_process_node, static) = {
    .function = ikev2_mngr_process_fn,
    .type = VLIB_NODE_TYPE_PROCESS,
    .name =
    "ikev2-manager-process",
};

static void
ikev2_lazy_init (ikev2_main_t *km)
{
  if (km->lazy_init_done)
    return;

  ikev2_crypto_init (km);

  mhash_init_vec_string (&km->profile_index_by_name, sizeof (uword));

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
  km->evp_ctx = EVP_CIPHER_CTX_new ();
  km->hmac_ctx = HMAC_CTX_new ();
#else
  EVP_CIPHER_CTX_init (&km->_evp_ctx);
  km->evp_ctx = &km->_evp_ctx;
  HMAC_CTX_init (&(km->_hmac_ctx));
  km->hmac_ctx = &km->_hmac_ctx;
#endif

  km->sa_by_ispi = hash_create (0, sizeof (uword));
  km->sa_by_local_spi = hash_create (0, sizeof (uword));
  km->sw_if_indices = hash_create (0, 0);

  km->punt_hdl = vlib_punt_client_register ("ikev2");

  km->dns_resolve_name_ptr =
    vlib_get_plugin_symbol ("dns_plugin.so", "dns_resolve_name");
  if (!km->dns_resolve_name_ptr)
    log_err ("cannot load symbols from dns plugin");

  km->handoff_ip4_fq_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
    .node_index = ikev2_node_ip4.index,
  });

  km->handoff_ip4_natt_fq_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
    .node_index = ikev2_node_ip4_natt.index,
  });

  km->handoff_ip6_fq_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
    .node_index = ikev2_node_ip6.index,
  });

  /* wake up ikev2 process */
  km->mngr_node_index = ikev2_mngr_process_node.index;
  vlib_process_signal_event (vlib_get_first_main (),
			     ikev2_mngr_process_node.index, 0, 0);

  km->lazy_init_done = 1;
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Internet Key Exchange (IKEv2) Protocol",
};
