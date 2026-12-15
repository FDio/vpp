/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#include <vppinfra/ptclosure.h>

__clib_export u8 **
clib_ptclosure_alloc (int n)
{
  u8 **rv = 0;
  u8 *row;
  int i;

  ASSERT (n > 0);

  vec_validate (rv, n - 1);
  for (i = 0; i < n; i++)
    {
      row = 0;
      vec_validate (row, n - 1);

      rv[i] = row;
    }
  return rv;
}

__clib_export void
clib_ptclosure_free (u8 ** ptc)
{
  u8 *row;
  int n = vec_len (ptc);
  int i;

  ASSERT (n > 0);

  for (i = 0; i < n; i++)
    {
      row = ptc[i];
      vec_free (row);
    }
  vec_free (ptc);
}

void
clib_ptclosure_copy (u8 ** dst, u8 ** src)
{
  int i, n;
  u8 *src_row, *dst_row;

  n = vec_len (dst);

  for (i = 0; i < vec_len (dst); i++)
    {
      src_row = src[i];
      dst_row = dst[i];
      clib_memcpy (dst_row, src_row, n);
    }
}

/*
 * compute the positive transitive closure
 * of a relation via Warshall's algorithm.
 *
 * Ref:
 * Warshall, Stephen (January 1962). "A theorem on Boolean matrices".
 * Journal of the ACM 9 (1): 11–12.
 *
 * foo[i][j] = 1 means that item i
 * "bears the relation" to item j.
 *
 * For example: "item i must be before item j"
 *
 * You could use a bitmap, but since the algorithm is
 * O(n**3) in the first place, large N is inadvisable...
 *
 */

__clib_export u8 **
clib_ptclosure (u8 ** orig)
{
  int i, j, k;
  int n;
  u8 **cur;

  n = vec_len (orig);
  cur = clib_ptclosure_alloc (n);

  clib_ptclosure_copy (cur, orig);

  /*
   * Warshall's algorithm. Updating in place is exact: iteration k
   * changes neither row k nor column k. A row which does not reach k
   * does not change either, so it is skipped.
   */
  for (k = 0; k < n; k++)
    for (i = 0; i < n; i++)
      if (cur[i][k])
	for (j = 0; j < n; j++)
	  cur[i][j] |= cur[k][j];

  return cur;
}
