/*
 * vrrp_auth.h - VRRPv3 authentication trailer
 *
 * Copyright (c) 2026 Rubicon Communications, LLC d/b/a Netgate
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
#ifndef __included_vrrp_auth_h__
#define __included_vrrp_auth_h__

#include <vrrp/vrrp.h>
#include <vrrp/vrrp_packet.h>

/*
 * draft-cassen-vrrp-auth-hmac. The VRRP message (header + addresses) is
 * followed by a 28-octet trailer:
 *
 *   u8  auth type (1 = HMAC-SHA-256-128)
 *   u8  key id (1..255)
 *   u16 reserved (0)
 *   u64 sequence: u32 seconds, u16 subseconds, u16 counter
 *   u8  hmac[16]
 *
 * HMAC-SHA-256 is computed over: pseudo-header (family, version, VRID, 0,
 * 16-octet source address) || VRRP message with the checksum read as zero
 * || trailer with the HMAC field zeroed. The VRRP checksum is computed after
 * the HMAC is written: for IPv4 it covers the VRRP message only, for IPv6
 * the whole payload, trailer included.
 *
 * The sequence number is a timestamp; advertisements outside the freshness
 * window are dropped before the key lookup.
 */

#define VRRP_AUTH_TRAILER_LEN	       28
#define VRRP_AUTH_HMAC_LEN	       16
#define VRRP_AUTH_PSEUDO_LEN	       20
#define VRRP_AUTH_TYPE_HMAC_SHA256_128 1

typedef CLIB_PACKED (struct {
  u8 type;
  u8 key_id;
  u16 reserved;
  u64 seq;
  u8 hmac[VRRP_AUTH_HMAC_LEN];
}) vrrp_auth_trailer_t;

STATIC_ASSERT_SIZEOF (vrrp_auth_trailer_t, VRRP_AUTH_TRAILER_LEN);

#define foreach_vrrp_auth_result                                                                   \
  _ (OK, "ok")                                                                                     \
  _ (NONE, "no trailer")                                                                           \
  _ (LEN, "bad length")                                                                            \
  _ (TYPE, "unknown type")                                                                         \
  _ (STALE, "outside freshness window")                                                            \
  _ (KEY_ID, "unknown key id")                                                                     \
  _ (HMAC, "bad hmac")

typedef enum
{
#define _(f, s) VRRP_AUTH_##f,
  foreach_vrrp_auth_result
#undef _
} vrrp_auth_result_t;

always_inline u8
vrrp_auth_signs (vrrp_vr_t *vr)
{
  return (vr->auth.mode == VRRP_AUTH_MODE_PERMISSIVE || vr->auth.mode == VRRP_AUTH_MODE_ENFORCE) &&
	 vr->auth.tx_key_id != 0;
}

always_inline vrrp_auth_key_t *
vrrp_auth_key_find (vrrp_vr_t *vr, u8 id)
{
  int i;

  if (id == 0)
    return 0;
  for (i = 0; i < VRRP_AUTH_MAX_KEYS; i++)
    if (vr->auth.keys[i].id == id)
      return &vr->auth.keys[i];
  return 0;
}

/* Number of trailer octets an advertisement from this VR carries. */
always_inline u16
vrrp_auth_trailer_len (vrrp_vr_t *vr)
{
  return vrrp_auth_signs (vr) ? VRRP_AUTH_TRAILER_LEN : 0;
}

/*
 * Sign a message: write a trailer at msg + msglen and the HMAC into it.
 * The checksum field must be zero. Main thread only (advances tx_seq).
 */
/* the freshness window of a VR in seconds */
always_inline f64
vrrp_auth_window (vrrp_vr_t *vr)
{
  f64 w;

  if (vr->auth.window)
    return vr->auth.window;
  w = 3.0 * vr->config.adv_interval / 100.0; /* adv_interval is in centiseconds */
  return w < VRRP_AUTH_WINDOW_FLOOR ? VRRP_AUTH_WINDOW_FLOOR : w;
}

/* the timestamp of a sequence number, in seconds: Seconds.Subseconds */
always_inline f64
vrrp_auth_seq_time (u64 seq)
{
  return (f64) (seq >> 32) + (f64) ((seq >> 16) & 0xffff) / 65536.0;
}

int vrrp_auth_sign (vlib_main_t *vm, vrrp_vr_t *vr, vrrp_header_t *msg, u16 msglen, const void *src,
		    u8 is_ipv6);

/*
 * Verify a received payload of payload_len octets. Stateless, safe on
 * workers. On VRRP_AUTH_OK, *seq holds the sequence for the replay check,
 * which the main thread does. VRRP_AUTH_NONE means no trailer is present.
 */
vrrp_auth_result_t vrrp_auth_verify (vlib_main_t *vm, vrrp_vr_t *vr, vrrp_header_t *msg,
				     u16 payload_len, const void *src, u8 is_ipv6, u64 *seq);

/* Replay check and high-water mark update. Main thread only. */
int vrrp_auth_replay_ok (vrrp_vr_t *vr, const ip46_address_t *src, u8 is_ipv6, u64 seq);

#endif /* __included_vrrp_auth_h__ */
