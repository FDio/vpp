/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Ericsson and/or its affiliates.
 */

/*
 * af_packet_test.c - unit tests for the af_packet RX ring purge done across
 * an admin down/up cycle.
 *
 * The kernel side of the ring is simulated: the tests build a fake RX queue in
 * memory and set the per block / per frame status words the way the kernel
 * would, including handing a kernel owned block over after the purge (block
 * retirement), which cannot be triggered deterministically with a real socket.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vppinfra/mhash.h>
#include <vpp/app/version.h>
#include <af_packet/af_packet.h>

#define AFP_TEST_V3_BLOCK_NR   8
#define AFP_TEST_V3_BLOCK_SIZE 256
#define AFP_TEST_V2_FRAME_NR   16
#define AFP_TEST_V2_FRAME_SIZE 64

#define AFP_TEST(_cond, _comment, _args...)                                                        \
  do                                                                                               \
    {                                                                                              \
      if (!(_cond))                                                                                \
	{                                                                                          \
	  err = clib_error_return (0, "line %d: " _comment, __LINE__, ##_args);                    \
	  goto done;                                                                               \
	}                                                                                          \
    }                                                                                              \
  while (0)

typedef struct
{
  af_packet_queue_t q;
  u8 *mem;
} afp_test_ring_t;

static void
afp_test_ring_init (afp_test_ring_t *r, u8 is_v3)
{
  u32 n = is_v3 ? AFP_TEST_V3_BLOCK_NR : 1;
  u32 size = is_v3 ? AFP_TEST_V3_BLOCK_NR * AFP_TEST_V3_BLOCK_SIZE :
		     AFP_TEST_V2_FRAME_NR * AFP_TEST_V2_FRAME_SIZE;

  clib_memset (r, 0, sizeof (*r));
  vec_validate (r->q.rx_req, 0);
  if (is_v3)
    {
      r->q.rx_req->req3.tp_block_nr = AFP_TEST_V3_BLOCK_NR;
      r->q.rx_req->req3.tp_block_size = AFP_TEST_V3_BLOCK_SIZE;
    }
  else
    {
      r->q.rx_req->req.tp_block_nr = 1;
      r->q.rx_req->req.tp_block_size = size;
      r->q.rx_req->req.tp_frame_nr = AFP_TEST_V2_FRAME_NR;
      r->q.rx_req->req.tp_frame_size = AFP_TEST_V2_FRAME_SIZE;
    }

  /* all blocks / frames start kernel owned and empty */
  r->mem = clib_mem_alloc_aligned (size, CLIB_CACHE_LINE_BYTES);
  clib_memset (r->mem, 0, size);
  vec_validate (r->q.rx_ring, n - 1);
  for (u32 i = 0; i < n; i++)
    r->q.rx_ring[i] = r->mem + i * AFP_TEST_V3_BLOCK_SIZE;
}

static void
afp_test_ring_free (afp_test_ring_t *r)
{
  clib_mem_free (r->mem);
  vec_free (r->q.rx_ring);
  vec_free (r->q.rx_req);
}

static block_desc_t *
afp_test_block (afp_test_ring_t *r, u32 b)
{
  return (block_desc_t *) r->q.rx_ring[b];
}

/* what the kernel does when it fills (num_pkts) or hands over a block */
static void
afp_test_block_set (afp_test_ring_t *r, u32 b, u32 status, u32 num_pkts)
{
  afp_test_block (r, b)->hdr.bh1.block_status = status;
  afp_test_block (r, b)->hdr.bh1.num_pkts = num_pkts;
}

static u32
afp_test_block_status (afp_test_ring_t *r, u32 b)
{
  return afp_test_block (r, b)->hdr.bh1.block_status;
}

static tpacket2_hdr_t *
afp_test_frame (afp_test_ring_t *r, u32 f)
{
  return (tpacket2_hdr_t *) (r->q.rx_ring[0] + f * AFP_TEST_V2_FRAME_SIZE);
}

/*
 * Purge while the block the kernel is filling still holds packets queued
 * before admin down, then let the kernel hand that block over: the whole block
 * is dropped (also the fresh packets sharing it) and the next block, holding
 * fresh packets only, is left for the input node.
 */
static clib_error_t *
afp_test_v3_kernel_owned_block (vlib_main_t *vm)
{
  clib_error_t *err = 0;
  afp_test_ring_t r;
  u32 n, n_stale = ~0;

  afp_test_ring_init (&r, 1);
  r.q.next_rx_block = 0;
  afp_test_block_set (&r, 0, TP_STATUS_USER, 2);
  afp_test_block_set (&r, 1, TP_STATUS_USER, 3);
  afp_test_block_set (&r, 2, TP_STATUS_KERNEL, 4); /* open, 4 old packets */

  n = af_packet_v3_purge_rx_queue (&r.q);
  AFP_TEST (n == 5, "purged %u packets, expected 5", n);
  AFP_TEST (afp_test_block_status (&r, 0) == TP_STATUS_KERNEL, "block 0 not returned");
  AFP_TEST (afp_test_block_status (&r, 1) == TP_STATUS_KERNEL, "block 1 not returned");
  AFP_TEST (r.q.next_rx_block == 2, "next_rx_block %u, expected 2", r.q.next_rx_block);
  AFP_TEST (r.q.drop_next_rx_block == 1, "kernel owned block with packets not marked");

  /* input node runs before the kernel hands the block over: nothing to do */
  AFP_TEST (af_packet_v3_drop_stale_block (&r.q, &n_stale) == 0,
	    "kernel owned block dropped before handover");
  AFP_TEST (r.q.next_rx_block == 2, "next_rx_block moved to %u", r.q.next_rx_block);
  AFP_TEST (r.q.drop_next_rx_block == 1, "mark cleared before handover");

  /* link up: 2 fresh packets complete block 2, which the kernel hands over,
   * and block 3 is filled with fresh packets only */
  afp_test_block_set (&r, 2, TP_STATUS_USER, 6);
  afp_test_block_set (&r, 3, TP_STATUS_USER, 5);

  AFP_TEST (af_packet_v3_drop_stale_block (&r.q, &n_stale) == 1, "handed over block not dropped");
  AFP_TEST (n_stale == 6, "dropped %u packets, expected 6", n_stale);
  AFP_TEST (afp_test_block_status (&r, 2) == TP_STATUS_KERNEL, "block 2 not returned");
  AFP_TEST (r.q.next_rx_block == 3, "next_rx_block %u, expected 3", r.q.next_rx_block);
  AFP_TEST (r.q.drop_next_rx_block == 0, "mark not cleared");
  AFP_TEST (afp_test_block_status (&r, 3) == TP_STATUS_USER, "block with fresh packets touched");
  AFP_TEST (afp_test_block (&r, 3)->hdr.bh1.num_pkts == 5, "fresh packets lost");

done:
  afp_test_ring_free (&r);
  return err;
}

/* A partially consumed first block only counts the frames left in it, the
 * walk wraps around the end of the ring, and the pending read state is reset.
 */
static clib_error_t *
afp_test_v3_partial_first_block (vlib_main_t *vm)
{
  clib_error_t *err = 0;
  afp_test_ring_t r;
  u32 n;

  afp_test_ring_init (&r, 1);
  r.q.next_rx_block = 6;
  r.q.is_rx_pending = 1;
  r.q.num_rx_pkts = 2;
  r.q.rx_frame_offset = 128;
  r.q.drop_next_rx_block = 1; /* stale mark from an earlier cycle */
  afp_test_block_set (&r, 6, TP_STATUS_USER, 7);
  afp_test_block_set (&r, 7, TP_STATUS_USER, 3);

  n = af_packet_v3_purge_rx_queue (&r.q);
  AFP_TEST (n == 5, "purged %u packets, expected 2 + 3", n);
  AFP_TEST (r.q.next_rx_block == 0, "next_rx_block %u, expected 0", r.q.next_rx_block);
  AFP_TEST (r.q.drop_next_rx_block == 0, "empty kernel owned block marked");
  AFP_TEST (!r.q.is_rx_pending && !r.q.num_rx_pkts && !r.q.rx_frame_offset,
	    "pending read state not reset");

done:
  afp_test_ring_free (&r);
  return err;
}

/* All blocks user owned: every block is returned and the walk ends where it
 * started. That block was just returned by the purge, its num_pkts is stale,
 * so it must not be marked (that would drop fresh packets later). */
static clib_error_t *
afp_test_v3_full_wrap (vlib_main_t *vm)
{
  clib_error_t *err = 0;
  afp_test_ring_t r;
  u32 n;

  afp_test_ring_init (&r, 1);
  r.q.next_rx_block = 3;
  for (u32 b = 0; b < AFP_TEST_V3_BLOCK_NR; b++)
    afp_test_block_set (&r, b, TP_STATUS_USER, 1);

  n = af_packet_v3_purge_rx_queue (&r.q);
  AFP_TEST (n == AFP_TEST_V3_BLOCK_NR, "purged %u packets, expected %u", n, AFP_TEST_V3_BLOCK_NR);
  for (u32 b = 0; b < AFP_TEST_V3_BLOCK_NR; b++)
    AFP_TEST (afp_test_block_status (&r, b) == TP_STATUS_KERNEL, "block %u not returned", b);
  AFP_TEST (r.q.next_rx_block == 3, "next_rx_block %u, expected 3", r.q.next_rx_block);
  AFP_TEST (r.q.drop_next_rx_block == 0, "block marked after a full wrap");

done:
  afp_test_ring_free (&r);
  return err;
}

/* Nothing queued: nothing dropped, cursor unchanged, nothing marked. */
static clib_error_t *
afp_test_v3_empty (vlib_main_t *vm)
{
  clib_error_t *err = 0;
  afp_test_ring_t r;
  u32 n;

  afp_test_ring_init (&r, 1);
  r.q.next_rx_block = 5;

  n = af_packet_v3_purge_rx_queue (&r.q);
  AFP_TEST (n == 0, "purged %u packets, expected 0", n);
  AFP_TEST (r.q.next_rx_block == 5, "next_rx_block %u, expected 5", r.q.next_rx_block);
  AFP_TEST (r.q.drop_next_rx_block == 0, "empty kernel owned block marked");

done:
  afp_test_ring_free (&r);
  return err;
}

/* TPACKET_V2: user owned frames are returned one by one, across the end of the
 * ring, up to the first kernel owned frame. */
static clib_error_t *
afp_test_v2 (vlib_main_t *vm)
{
  clib_error_t *err = 0;
  afp_test_ring_t r;
  u32 f, n;

  afp_test_ring_init (&r, 0);
  r.q.next_rx_frame = 14;
  for (f = 0; f < 4; f++)
    afp_test_frame (&r, (14 + f) % AFP_TEST_V2_FRAME_NR)->tp_status = TP_STATUS_USER;

  n = af_packet_v2_purge_rx_queue (&r.q);
  AFP_TEST (n == 4, "purged %u packets, expected 4", n);
  AFP_TEST (r.q.next_rx_frame == 2, "next_rx_frame %u, expected 2", r.q.next_rx_frame);
  for (f = 0; f < AFP_TEST_V2_FRAME_NR; f++)
    AFP_TEST (afp_test_frame (&r, f)->tp_status == TP_STATUS_KERNEL, "frame %u not returned", f);

done:
  afp_test_ring_free (&r);
  return err;
}

static clib_error_t *
afp_test_rx_purge_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  static const struct
  {
    char *name;
    clib_error_t *(*fn) (vlib_main_t *vm);
  } tests[] = {
    { "v3 kernel owned block", afp_test_v3_kernel_owned_block },
    { "v3 partial first block", afp_test_v3_partial_first_block },
    { "v3 full wrap", afp_test_v3_full_wrap },
    { "v3 empty", afp_test_v3_empty },
    { "v2", afp_test_v2 },
  };
  clib_error_t *err;

  for (u32 i = 0; i < ARRAY_LEN (tests); i++)
    {
      err = tests[i].fn (vm);
      if (err)
	return err;
      vlib_cli_output (vm, "af_packet rx-purge %s: PASS", tests[i].name);
    }
  return 0;
}

VLIB_CLI_COMMAND (afp_test_rx_purge_command, static) = {
  .path = "test af_packet rx-purge",
  .short_help = "test af_packet rx-purge",
  .function = afp_test_rx_purge_command_fn,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "AF_PACKET - Unit Test",
  .default_disabled = 1,
};
