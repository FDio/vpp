/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2015 Cisco and/or its affiliates.
 */

#ifndef included_vppinfra_pcap_funcs_h
#define included_vppinfra_pcap_funcs_h

/** Write out data to output file. */
clib_error_t *pcap_close (pcap_main_t * pm);
clib_error_t *pcap_write (pcap_main_t * pm);

/** Read data from file. */
clib_error_t *pcap_read (pcap_main_t * pm);

/** Close the file created by pcap_write function. */
clib_error_t *pcap_close (pcap_main_t * pm);

/* Reserve a plain byte vector without losing existing capture on failure.
 * Callers serialize access and bound the requested size before appending. */
static inline int
pcap_data_reserve (pcap_main_t *pm, uword needed, uword limit)
{
  uword capacity = vec_max_bytes (pm->pcap_data);
  uword len = vec_len (pm->pcap_data);
  u8 *data;
  vec_attr_t attr = { .elt_sz = 1 };

  if (needed > limit || needed > (uword) ~0U)
    return 0;
  if (needed <= capacity)
    return 1;

  /* Geometric growth stays inside the caller's logical capture budget. */
  capacity = clib_min (limit, capacity + capacity / 2);
  capacity = clib_max (needed, capacity);
  if (pm->pcap_data)
    {
      attr.align = vec_get_align (pm->pcap_data);
      attr.heap = vec_get_heap (pm->pcap_data);
    }
  data = _vec_alloc_internal_or_null (capacity, &attr);
  if (data == 0 && capacity != needed)
    data = _vec_alloc_internal_or_null (needed, &attr);
  if (data == 0)
    return 0;
  if (len)
    clib_memcpy_fast (data, pm->pcap_data, len);
  vec_set_len (data, len);
  vec_free (pm->pcap_data);
  pm->pcap_data = data;
  return 1;
}

/**
 * @brief Add packet
 *
 * @param *pm - pcap_main_t
 * @param time_now - f64
 * @param n_bytes_in_trace - u32
 * @param n_bytes_in_packet - u32
 *
 * @return Packet Data
 *
 */
static inline void *
pcap_add_packet (pcap_main_t * pm,
		 f64 time_now, u32 n_bytes_in_trace, u32 n_bytes_in_packet)
{
  pcap_packet_header_t *h;
  u8 *d;

  vec_add2 (pm->pcap_data, d, sizeof (h[0]) + n_bytes_in_trace);
  h = (void *) (d);
  h->time_in_sec = time_now;
  h->time_in_usec = 1e6 * (time_now - h->time_in_sec);
  h->n_packet_bytes_stored_in_file = n_bytes_in_trace;
  h->n_bytes_in_packet = n_bytes_in_packet;
  __atomic_fetch_add (&pm->n_packets_captured, 1, __ATOMIC_RELAXED);
  return h->data;
}

#endif /* included_vppinfra_pcap_funcs_h */
