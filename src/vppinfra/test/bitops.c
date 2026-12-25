/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 Pavel Lavrukhin
 */

#include <vppinfra/format.h>
#include <vppinfra/test/test.h>

/* not inlined, so n_bits is not a compile time constant */
__test_funct_fn uword
uword_bitmap_get_multiple_wrapper (uword *bmp, uword i, uword n_bits)
{
  return uword_bitmap_get_multiple (bmp, i, n_bits);
}

__test_funct_fn uword
uword_bitmap_get_multiple_no_check_wrapper (uword *bmp, uword i, uword n_bits)
{
  return uword_bitmap_get_multiple_no_check (bmp, i, n_bits);
}

static clib_error_t *
test_uword_bitmap_get_multiple (clib_error_t *err)
{
  uword bitmaps[][2] = {
    { ~(uword) 0, ~(uword) 0 },
    { (uword) 0x8123456789abcdefULL, (uword) 0xfedcba9876543211ULL },
  };

  FOREACH_ARRAY_ELT (bmp, bitmaps)
    for (uword n_bits = 0; n_bits <= uword_bits; n_bits++)
      for (uword i = 0; i < uword_bits; i++)
	{
	  uword rv, expected = 0;

	  for (uword j = 0; j < n_bits; j++)
	    expected |= uword_bitmap_is_bit_set (*bmp, i + j) << j;

	  rv = uword_bitmap_get_multiple_wrapper (*bmp, i, n_bits);
	  if (rv != expected)
	    return clib_error_return (err,
				      "get_multiple: bitmap %u offset %lu n_bits %lu: "
				      "expected 0x%lx, got 0x%lx",
				      (u32) (bmp - bitmaps), i, n_bits, expected, rv);

	  if (i + n_bits > uword_bits)
	    continue;

	  rv = uword_bitmap_get_multiple_no_check_wrapper (*bmp, i, n_bits);
	  if (rv != expected)
	    return clib_error_return (err,
				      "get_multiple_no_check: bitmap %u offset %lu n_bits %lu: "
				      "expected 0x%lx, got 0x%lx",
				      (u32) (bmp - bitmaps), i, n_bits, expected, rv);
	}

  return err;
}

REGISTER_TEST (uword_bitmap_get_multiple) = {
  .name = "uword_bitmap_get_multiple",
  .fn = test_uword_bitmap_get_multiple,
};
