/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Cisco Systems, Inc.
 */

#pragma once

/*
 * Layout of the event log shared with other processes.
 *
 * The segment holds no pointers, so it can be mapped read-only at any
 * address. Everything is located by an offset from the start of the segment,
 * strings by an offset from the start of their area.
 *
 * Only libc types are used here, readers do not need vppinfra.
 */

#include <stdint.h>

enum
{
  ELOG_SHM_MAGIC = 0x676f6c65,
  ELOG_SHM_VERSION = 1,
};

typedef struct
{
  uint64_t offset;
  uint64_t size;
} elog_shm_area_t;

typedef struct
{
  uint64_t time_cycles;
  uint16_t event_type;
  uint16_t track;
  uint8_t data[20];
} elog_shm_event_t;

/* offsets into the names area */
typedef struct
{
  uint32_t format;
  uint32_t format_args;
  /* n_enum_strings null terminated strings, one after another */
  uint32_t enum_strings;
  uint32_t n_enum_strings;
} elog_shm_type_t;

typedef struct
{
  uint32_t name;
} elog_shm_track_t;

typedef struct
{
  uint32_t magic;
  uint32_t version;
  uint64_t size;

  /* number of events in the ring, power of 2 */
  uint32_t ring_size;

  /* elog_shm_event_t[ring_size] */
  elog_shm_area_t ring;
  /* elog_shm_type_t[], indexed by event type */
  elog_shm_area_t types;
  /* elog_shm_track_t[], indexed by track */
  elog_shm_area_t tracks;
  /* strings of types and tracks */
  elog_shm_area_t names;
  /* string table, indexed by string arguments of events */
  elog_shm_area_t strings;

  /* cpu clock and nanoseconds since the epoch when the log started */
  uint64_t init_time_cpu;
  uint64_t init_time_os_nsec;
  double seconds_per_clock;

  /* Where the uint32_t number of events logged so far is, the event n is in
     the slot n & (ring_size - 1). It goes back to zero when the log is
     cleared. */
  uint64_t n_total_events_offset;

  /* Only complete entries are counted. An event can show up shortly before
     the type, track or string it refers to. */
  uint32_t n_types;
  uint32_t n_tracks;
  uint32_t strings_bytes;
} elog_shm_header_t;
