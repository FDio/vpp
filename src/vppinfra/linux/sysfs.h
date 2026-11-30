/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2017 Cisco and/or its affiliates.
 */

#ifndef included_linux_sysfs_h
#define included_linux_sysfs_h

#include <vppinfra/error.h>
#include <vppinfra/bitmap.h>

__clib_borrows clib_error_t *clib_sysfs_write (char *file_name, char *fmt, ...)
  __clib_format_fn (2);

__clib_borrows clib_error_t *clib_sysfs_read (char *file_name, char *fmt, ...)
  __clib_unformat_fn (2);

clib_error_t *clib_sysfs_set_nr_hugepages (int numa_node,
					   int log2_page_size, int nr);
clib_error_t *clib_sysfs_get_nr_hugepages (int numa_node,
					   int log2_page_size, int *v);
clib_error_t *clib_sysfs_get_free_hugepages (int numa_node,
					     int log2_page_size, int *v);
clib_error_t *clib_sysfs_get_surplus_hugepages (int numa_node,
						int log2_page_size, int *v);
clib_error_t *clib_sysfs_prealloc_hugepages (int numa_node,
					     int log2_page_size, int nr);

uword *clib_sysfs_read_bitmap (char *fmt, ...) __clib_format_fn (1);

#endif /* included_linux_sysfs_h */
