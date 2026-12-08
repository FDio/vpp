/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* pcap.c: libpcap packet capture format */

#include <fcntl.h>
#include <vppinfra/format.h>
#include <vppinfra/pcap.h>

/**
 * @file
 * @brief PCAP function.
 *
 * Usage:
 *
 * <code><pre>
 * \#include <vppinfra/pcap.h>
 *
 * static pcap_main_t pcap = {
 *  .file_name = "/tmp/ip4",
 *  .n_packets_to_capture = 2,
 *  .packet_type = PCAP_PACKET_TYPE_ip,
 * };
 * </pre></code>
 *
 * To add a buffer:
 *
 *  <code><pre>pcap_add_buffer (&pcap, vm, pi0, 128);</pre></code>
 *
 * File will be written after @c n_packets_to_capture or call to pcap_write (&amp;pcap).
 *
*/

/**
 * @brief Close PCAP file
 *
 * @return rc - clib_error_t
 *
 */
__clib_export clib_error_t *
pcap_close (pcap_main_t * pm)
{
  close (pm->file_descriptor);
  pm->flags &= ~PCAP_MAIN_INIT_DONE;
  pm->file_descriptor = -1;
  return 0;
}

/**
 * @brief Free the buffer of the captured packets
 */
__clib_export void
pcap_buffer_free (pcap_main_t *pm)
{
  uword page_sz = clib_mem_get_page_size ();

  /* clib_mem_vm_reserve leaves a guard page before the start */
  if (pm->buffer)
    munmap (pm->buffer - page_sz, pm->buffer_size + page_sz);

  pm->buffer = 0;
  pm->buffer_size = 0;
  pm->n_buffer_mapped = 0;
  pm->n_buffer_bytes = 0;
  pm->n_pcap_data_written = 0;
}

/**
 * @brief Map the reserved buffer up to n_bytes, in chunks of
 * PCAP_BUFFER_CHUNK_SIZE
 *
 * @return 0 if the buffer is full or there is no memory
 *
 */
__clib_export int
pcap_buffer_map (pcap_main_t *pm, uword n_bytes)
{
  int flags = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
  uword size;
  void *base;

  if (n_bytes > pm->buffer_size)
    return 0;

  size = round_pow2 (n_bytes - pm->n_buffer_mapped, PCAP_BUFFER_CHUNK_SIZE);
  size = clib_min (size, pm->buffer_size - pm->n_buffer_mapped);
  base = pm->buffer + pm->n_buffer_mapped;

  /* the pages are faulted in here, not while packets are copied */
#ifdef MAP_POPULATE
  flags |= MAP_POPULATE;
#endif

  if (mmap (base, size, PROT_READ | PROT_WRITE, flags, -1, 0) == MAP_FAILED)
    return 0;

  pm->n_buffer_mapped += size;
  return 1;
}

/**
 * @brief Allocate the buffer of the captured packets
 *
 * @return rc - clib_error_t
 *
 */
__clib_export clib_error_t *
pcap_buffer_alloc (pcap_main_t *pm, uword size)
{
  uword base;

  pcap_buffer_free (pm);

  size = round_pow2 (size, clib_mem_get_page_size ());
  base = clib_mem_vm_reserve (0, size, 0);
  if (base == ~0)
    return clib_error_return (0, "failed to reserve %U for the capture buffer", format_memory_size,
			      size);

  pm->buffer = uword_to_pointer (base, u8 *);
  pm->buffer_size = size;

  if (size && pcap_buffer_map (pm, 1) == 0)
    {
      pcap_buffer_free (pm);
      return clib_error_return (0, "not enough memory for the capture buffer");
    }

  return 0;
}

/**
 * @brief Write PCAP file
 *
 * @return rc - clib_error_t
 *
 */
__clib_export clib_error_t *
pcap_write (pcap_main_t * pm)
{
  clib_error_t *error = 0;

  if (!(pm->flags & PCAP_MAIN_INIT_DONE))
    {
      pcap_file_header_t fh;
      int n;

      if (!pm->file_name)
	pm->file_name = "/tmp/vnet.pcap";

      pm->file_descriptor =
	open (pm->file_name, O_CREAT | O_TRUNC | O_WRONLY, 0664);
      if (pm->file_descriptor < 0)
	{
	  error =
	    clib_error_return_unix (0, "failed to open `%s'", pm->file_name);
	  goto done;
	}

      pm->flags |= PCAP_MAIN_INIT_DONE;
      pm->n_packets_captured = 0;
      pm->n_pcap_data_written = 0;
      clib_spinlock_init (&pm->lock);

      /* Write file header. */
      clib_memset (&fh, 0, sizeof (fh));
      fh.magic = 0xa1b2c3d4;
      fh.major_version = 2;
      fh.minor_version = 4;
      fh.time_zone = 0;
      fh.max_packet_size_in_bytes = 1 << 16;
      fh.packet_type = pm->packet_type;
      n = write (pm->file_descriptor, &fh, sizeof (fh));
      if (n != sizeof (fh))
	{
	  if (n < 0)
	    error =
	      clib_error_return_unix (0, "write file header `%s'",
				      pm->file_name);
	  else
	    error =
	      clib_error_return (0, "short write of file header `%s'",
				 pm->file_name);
	  goto done;
	}
    }

  while (pm->n_buffer_bytes > pm->n_pcap_data_written)
    {
      i64 n = pm->n_buffer_bytes - pm->n_pcap_data_written;

      n = write (pm->file_descriptor, pm->buffer + pm->n_pcap_data_written, n);

      if (n < 0 && unix_error_is_fatal (errno))
	{
	  error = clib_error_return_unix (0, "write `%s'", pm->file_name);
	  goto done;
	}
      pm->n_pcap_data_written += n;
    }

  if (pm->n_pcap_data_written >= pm->n_buffer_bytes)
    {
      pm->n_buffer_bytes = 0;
      pm->n_pcap_data_written = 0;
    }

done:
  if (error)
    {
      if (pm->file_descriptor >= 0)
	close (pm->file_descriptor);
    }
  return error;
}

/**
 * @brief Read PCAP file
 *
 * @return rc - clib_error_t
 *
 */
__clib_export clib_error_t *
pcap_read (pcap_main_t * pm)
{
  clib_error_t *error = 0;
  int fd, need_swap, n;
  pcap_file_header_t fh;
  pcap_packet_header_t ph;

  fd = open (pm->file_name, O_RDONLY);
  if (fd < 0)
    {
      error = clib_error_return_unix (0, "open `%s'", pm->file_name);
      goto done;
    }

  if (read (fd, &fh, sizeof (fh)) != sizeof (fh))
    {
      error =
	clib_error_return_unix (0, "read file header `%s'", pm->file_name);
      goto done;
    }

  need_swap = 0;
  if (fh.magic == 0xd4c3b2a1)
    {
      need_swap = 1;
#define _(t,f) fh.f = clib_byte_swap_##t (fh.f);
      foreach_pcap_file_header;
#undef _
    }

  if (fh.magic != 0xa1b2c3d4)
    {
      error = clib_error_return (0, "bad magic `%s'", pm->file_name);
      goto done;
    }

  pm->min_packet_bytes = 0;
  pm->max_packet_bytes = 0;
  while ((n = read (fd, &ph, sizeof (ph))) != 0)
    {
      u8 *data;
      u64 timestamp;
      u32 timestamp_sec;
      u32 timestamp_usec;

      if (need_swap)
	{
#define _(t,f) ph.f = clib_byte_swap_##t (ph.f);
	  foreach_pcap_packet_header;
#undef _
	}

      data = vec_new (u8, ph.n_bytes_in_packet);
      if (read (fd, data, ph.n_packet_bytes_stored_in_file) !=
	  ph.n_packet_bytes_stored_in_file)
	{
	  error = clib_error_return (0, "short read `%s'", pm->file_name);
	  goto done;
	}

      if (vec_len (pm->packets_read) == 0)
	pm->min_packet_bytes = pm->max_packet_bytes = ph.n_bytes_in_packet;
      else
	{
	  pm->min_packet_bytes =
	    clib_min (pm->min_packet_bytes, ph.n_bytes_in_packet);
	  pm->max_packet_bytes =
	    clib_max (pm->max_packet_bytes, ph.n_bytes_in_packet);
	}

      timestamp_sec = ph.time_in_sec;
      timestamp_usec = ph.time_in_usec;
      timestamp = ((u64) timestamp_sec) * 1000000 + (u64) timestamp_usec;
      vec_add1 (pm->packets_read, data);
      vec_add1 (pm->timestamps, timestamp);
    }

done:
  if (fd >= 0)
    close (fd);
  return error;
}
