/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

#include <vppinfra/format_table.h>
#include <vppinfra/mem_heap_internal.h>

__clib_export u8 *
format_clib_mem_usage (u8 *s, va_list *va)
{
  int verbose = va_arg (*va, int);
  return format (s, "$$$$ heap at %llx verbose %d", clib_mem_get_heap (), verbose);
}

static uword
clib_mem_heap_used_bytes (clib_mem_heap_t *h, uword *huge_bytes)
{
  uword used = 0, huge = 0;

  for (u32 i = 0; i < h->n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;

      clib_mem_lock (h, &a->lock);
      used += a->used_bytes;
      clib_mem_unlock (h, &a->lock);
      huge += __atomic_load_n (&a->huge_blocks, __ATOMIC_RELAXED) << CLIB_MEM_LOG2_BLOCK_SZ;
    }

  if (huge_bytes)
    *huge_bytes = huge;
  return used + huge;
}

static uword
clib_mem_heap_meta_bytes (clib_mem_heap_t *h)
{
  uword meta = 0;

  for (u32 i = 0; i < h->n_arenas; i++)
    meta += h->arenas[i].meta_blocks;

  return meta << CLIB_MEM_LOG2_BLOCK_SZ;
}

/* used includes huge */
static void
clib_mem_usage_set (clib_mem_heap_t *h, clib_mem_usage_t *usage, uword used, uword huge)
{
  uword total = (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ, meta = clib_mem_heap_meta_bytes (h);

  *usage = (clib_mem_usage_t) {
    .bytes_total = total,
    .bytes_used = used,
    .bytes_free = total - used - meta,
    .bytes_overhead = meta,
    .bytes_free_reclaimed = __atomic_load_n (&h->returned_bytes, __ATOMIC_RELAXED),
    .bytes_used_mmap = huge,
    .bytes_max = total,
  };
}

__clib_export __clib_flatten void
clib_mem_get_heap_usage (clib_mem_heap_t *heap, clib_mem_usage_t *usage)
{
  uword huge, used = clib_mem_heap_used_bytes (heap, &huge);

  clib_mem_usage_set (heap, usage, used, huge);
}

__clib_export void
clib_mem_heap_get_stats (clib_mem_heap_t *h, clib_mem_heap_stats_t *s, int classes)
{
  clib_mem_heap_main_t *nm = &clib_mem_heap_main;
  u32 n_caches = __atomic_load_n (&h->n_caches, __ATOMIC_ACQUIRE), n_used_caches = 0;
  clib_mem_cache_t **caches = __atomic_load_n (&h->caches, __ATOMIC_ACQUIRE);
  clib_mem_arena_stats_t *as;
  clib_mem_cache_stats_t *cs;
  uword used = 0, huge = 0;

  vec_reset_length (s->arenas);
  vec_reset_length (s->caches);
  vec_validate (s->arenas, h->n_arenas - 1);

  if (classes && h->thread_cache)
    {
      for (u32 i = 0; i < n_caches; i++)
	n_used_caches += __atomic_load_n (caches + i, __ATOMIC_ACQUIRE) != 0;
      if (n_used_caches)
	vec_validate (s->caches, n_used_caches - 1);
    }

  s->thp_bytes = clib_mem_heap_thp_bytes (h);
  s->n_bind_failures = __atomic_load_n (&h->n_bind_failures, __ATOMIC_RELAXED);
  s->n_return_failures = __atomic_load_n (&h->n_return_failures, __ATOMIC_RELAXED);
  s->n_classes = h->max_class + 1;
  for (u32 c = 0; c < s->n_classes; c++)
    s->class_size[c] = nm->class_size[c];

  for (u32 i = 0; i < h->n_arenas; i++)
    {
      clib_mem_arena_t *a = h->arenas + i;
      uword a_huge = __atomic_load_n (&a->huge_blocks, __ATOMIC_RELAXED) << CLIB_MEM_LOG2_BLOCK_SZ;

      as = s->arenas + i;
      clib_mem_lock (h, &a->lock);
      *as = (clib_mem_arena_stats_t) {
	.numa_node = a->numa_node,
	.n_segs = a->n_segs,
	.n_slabs = a->n_slabs,
	.used_bytes = a->used_bytes + a_huge,
	.free_bytes = a->free_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.empty_slab_bytes = a->empty_slab_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.large_bytes = a->large_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.huge_bytes = a_huge,
      };

      for (u32 c = 0; classes && c < s->n_classes; c++)
	{
	  clib_mem_class_stats_t *cls = as->classes + c;

	  cls->size = nm->class_size[c];
	  cls->n_slabs = a->class_slabs[c];
	  cls->n_objs = (u64) a->class_slabs[c] * h->slab_n_objs[c];
	  cls->slab_bytes = (uword) a->class_slabs[c] * h->slab_blocks[c] << CLIB_MEM_LOG2_BLOCK_SZ;
	  cls->n_free = a->class_free[c];
	}

      clib_mem_unlock (h, &a->lock);
      used += as->used_bytes;
      huge += as->huge_bytes;
    }

  /* totals of what the arenas show, each arena is locked once */
  clib_mem_usage_set (h, &s->usage, used, huge);

  cs = s->caches;
  for (u32 i = 0; i < n_caches && cs < vec_end (s->caches); i++)
    {
      clib_mem_cache_t *cc = __atomic_load_n (caches + i, __ATOMIC_ACQUIRE);
      uword large_blocks;
      u32 arena;

      if (cc == 0)
	continue;

      arena = __atomic_load_n (&cc->arena, __ATOMIC_RELAXED);
      large_blocks = __atomic_load_n (&cc->large_blocks, __ATOMIC_RELAXED);
      *cs = (clib_mem_cache_stats_t) {
	.slot = i,
	.thread_index = __atomic_load_n (&cc->thread_index, __ATOMIC_RELAXED),
	.numa_node = h->arenas[arena].numa_node,
	.large_bytes = large_blocks << CLIB_MEM_LOG2_BLOCK_SZ,
	.n_refills = __atomic_load_n (&cc->n_refills, __ATOMIC_RELAXED),
	.n_flushes = __atomic_load_n (&cc->n_flushes, __ATOMIC_RELAXED),
      };

      for (u32 c = 0; c < s->n_classes; c++)
	{
	  u32 n = __atomic_load_n (cc->n_objs + c, __ATOMIC_RELAXED);

	  cs->n_objs[c] = n;
	  cs->small_bytes += (uword) n * nm->class_size[c];
	  s->arenas[arena].classes[c].n_cached += n;
	}
      cs++;
    }

  /* caches created meanwhile are left out */
  if (s->caches)
    vec_set_len (s->caches, cs - s->caches);

  /* objects in slabs which are neither free nor cached */
  if (classes)
    vec_foreach (as, s->arenas)
      for (u32 c = 0; c < s->n_classes; c++)
	{
	  clib_mem_class_stats_t *cls = as->classes + c;
	  u64 n_idle = cls->n_free + cls->n_cached;
	  cls->n_used = cls->n_objs > n_idle ? cls->n_objs - n_idle : 0;
	}
}

__clib_export void
clib_mem_heap_stats_free (clib_mem_heap_stats_t *s)
{
  vec_free (s->arenas);
  vec_free (s->caches);
}

static void
clib_mem_styled_newline (styled_text_t *st, u32 indent)
{
  styled_text_add (st, "\n%U", format_white_space, indent);
}

static void
clib_mem_arena_class_table (clib_mem_arena_stats_t *as, u32 n_classes, table_t *t)
{
  u32 row = 0;

  table_add_hdr_row (t, 7, "Size", "Slabs", "Objects", "Used", "Free", "Cached", "Memory");

  for (u32 c = 0; c < n_classes; c++)
    {
      clib_mem_class_stats_t *cls = as->classes + c;

      if (cls->n_slabs == 0 && cls->n_cached == 0)
	continue;

      table_format_cell (t, row, 0, "%u", cls->size);
      table_format_cell (t, row, 1, "%u", cls->n_slabs);
      table_format_cell (t, row, 2, "%lu", cls->n_objs);
      table_format_cell (t, row, 3, "%lu", cls->n_used);
      table_format_cell (t, row, 4, "%lu", cls->n_free);
      table_format_cell (t, row, 5, "%lu", cls->n_cached);
      table_format_cell (t, row, 6, "%U", format_memory_size, cls->slab_bytes);
      row++;
    }
}

/* a cache is refilled when empty, and half of a class flushed when full */
static void
clib_mem_heap_cache_table (clib_mem_heap_stats_t *s, table_t *t)
{
  clib_mem_cache_stats_t *cs;
  u32 row = 0;

  table_add_hdr_row (t, 7, "Slot", "Thread", "Numa", "Cached", "Large", "Refills", "Flushes");

  vec_foreach (cs, s->caches)
    {
      table_format_cell (t, row, 0, "%u", cs->slot);
      table_format_cell (t, row, 1, "%u", cs->thread_index);
      table_format_cell (t, row, 2, "%u", cs->numa_node);
      table_format_cell (t, row, 3, "%U", format_memory_size, cs->small_bytes);
      table_format_cell (t, row, 4, "%U", format_memory_size, cs->large_bytes);
      table_format_cell (t, row, 5, "%lu", cs->n_refills);
      table_format_cell (t, row, 6, "%lu", cs->n_flushes);
      row++;
    }
}

/* cached objects of each class by thread cache, for caches which have any;
 * the classes are split in two halves, so each cache takes two rows */
static void
clib_mem_heap_cache_class_table (clib_mem_heap_stats_t *s, table_t *t)
{
  u32 half = (s->n_classes + 1) >> 1, row = 0;
  clib_mem_cache_stats_t *cs;

  table_add_hdr_row (t, 1, "Thread");
  table_add_hdr_row (t, 0);

  for (u32 c = 0; c < s->n_classes; c++)
    table_format_cell (t, c < half ? -2 : -1, 1 + c % half, "%u", s->class_size[c]);

  vec_foreach (cs, s->caches)
    {
      if (cs->small_bytes == 0)
	continue;

      table_format_cell (t, row, 0, "%u", cs->thread_index);
      for (u32 c = 0; c < s->n_classes; c++)
	table_format_cell (t, row + (c >= half), 1 + c % half, "%u", cs->n_objs[c]);
      row += 2;
    }
}

static void
clib_mem_styled_table (styled_text_t *st, u32 indent, table_t *t, char *heading, ...)
{
  va_list va;
  u8 *h;

  va_start (va, heading);
  h = va_format (0, heading, &va);
  va_end (va);

  clib_mem_styled_newline (st, indent);
  styled_text_add_role (st, ST_R_HEADING, "%v", h);
  vec_free (h);
  clib_mem_styled_newline (st, indent + 2);
  styled_text_add (st, "%T", format_styled_table, t);
  table_free (t);
}

/* free runs and segment states, for debugging the allocator */
static void
clib_mem_heap_styled_internals (styled_text_t *st, clib_mem_heap_t *heap, u32 indent)
{
  u8 *map = 0;

  for (u32 i = 0; i < heap->n_arenas; i++)
    {
      clib_mem_arena_t *a = heap->arenas + i;
      clib_mem_styled_newline (st, indent);
      styled_text_add_role (st, ST_R_HEADING, "numa %u free runs:", a->numa_node);

      for (u32 k = 0; k < CLIB_MEM_N_SEG_KINDS; k++)
	for (u32 bi = 0; bi < CLIB_MEM_N_BUCKETS; bi++)
	  if (a->bucket_count[k][bi])
	    styled_text_add (st, " %u:%u/%u", k, bi, a->bucket_count[k][bi]);
    }

  for (u32 i = 0; i < heap->n_segs; i++)
    {
      u8 state = heap->seg_state[i];
      char c;

      if (state == CLIB_MEM_SEG_FREE)
	c = '.';
      else if (state == CLIB_MEM_SEG_RETURNED || state == CLIB_MEM_SEG_RETURNING ||
	       state == CLIB_MEM_SEG_RETURN_QUEUED || state == CLIB_MEM_SEG_UNUSED)
	c = '_';
      else if (state & CLIB_MEM_SEG_HUGE)
	c = 'H';
      else
	c = heap->seg_kind[i] == CLIB_MEM_SEG_KIND_SLAB ? 's' : 'l';

      vec_add1 (map, c);
    }

  clib_mem_styled_newline (st, indent);
  styled_text_add_role (st, ST_R_HEADING, "segments: ");
  styled_text_add (st, "%v", map);
  vec_free (map);
}

__clib_export void
styled_format_clib_mem_heap (styled_text_t *st, va_list *va)
{
  clib_mem_heap_t *heap = va_arg (*va, clib_mem_heap_t *);
  int verbose = va_arg (*va, int);
  u32 indent = format_get_indent (st->string) + 2;
  clib_mem_heap_stats_t s = {};
  clib_mem_usage_t *u = &s.usage;
  clib_mem_arena_stats_t *as;

  if (heap == 0)
    heap = clib_mem_get_heap ();

  clib_mem_heap_get_stats (heap, &s, verbose > 1);

  styled_text_add_marked (st, ST_R_VALUE, "base %{%p%}, size %{%U%}", heap->base,
			  format_memory_size, heap->size);

#define _(f, str)                                                                                  \
  if (heap->f)                                                                                     \
    styled_text_add (st, ", %s", str);
  foreach_clib_mem_heap_flag;
#undef _

#define _(f, str)                                                                                  \
  if (__atomic_load_n (&heap->f, __ATOMIC_RELAXED))                                                \
    styled_text_add (st, ", %s", str);
  foreach_clib_mem_heap_mode;
#undef _

  styled_text_add_marked (st, ST_R_HEADING, ", name '%{%s%}'", heap->name);

  if (heap->log2_page_sz != CLIB_MEM_PAGE_SZ_UNKNOWN)
    {
      clib_mem_page_stats_t stats;
      uword page_size = 1ull << heap->log2_page_sz;
      uword base = round_down_pow2 (pointer_to_uword (heap->base), page_size);
      uword n_pages = round_pow2 (heap->size, page_size) >> heap->log2_page_sz;
      clib_mem_get_page_stats ((void *) base, heap->log2_page_sz, n_pages, &stats);
      clib_mem_styled_newline (st, indent);
      styled_text_add_marked (st, ST_R_VALUE,
			      "page stats: page-size %{%U%}, total %{%lu%}, populated %{%lu%}, "
			      "not-populated %{%lu%}",
			      format_log2_page_size, stats.log2_page_sz, stats.total,
			      stats.populated, stats.not_populated);

      if (stats.unknown)
	styled_text_add_marked (st, ST_R_VALUE, ", unknown %{%lu%}", stats.unknown);

      for (int i = 0; i < CLIB_MAX_NUMAS; i++)
	if (stats.per_numa[i])
	  {
	    clib_mem_styled_newline (st, indent + 2);
	    styled_text_add_marked (st, ST_R_VALUE, "numa %{%u%}: %{%lu%} pages, %{%U%} bytes", i,
				    stats.per_numa[i], format_memory_size,
				    stats.per_numa[i] << stats.log2_page_sz);
	  }
    }

  clib_mem_styled_newline (st, indent);
  styled_text_add_marked (st, ST_R_VALUE,
			  "total: %{%U%}, used: %{%U%}, free: %{%U%}, overhead: %{%U%}, "
			  "returned: %{%U%}",
			  format_memory_size, u->bytes_total, format_memory_size, u->bytes_used,
			  format_memory_size, u->bytes_free, format_memory_size, u->bytes_overhead,
			  format_memory_size, u->bytes_free_reclaimed);

  if (__atomic_load_n (&heap->collapse, __ATOMIC_RELAXED))
    {
      clib_mem_styled_newline (st, indent);
      styled_text_add_marked (st, ST_R_VALUE, "transparent hugepages: %{%U%}", format_memory_size,
			      s.thp_bytes);
    }

  if (s.n_bind_failures || s.n_return_failures)
    {
      clib_mem_styled_newline (st, indent);
      styled_text_add_marked (st, ST_R_WARNING, "failed: numa bindings %{%u%}, page returns %{%u%}",
			      s.n_bind_failures, s.n_return_failures);
    }

  if (verbose > 0 || vec_len (s.arenas) > 1)
    vec_foreach (as, s.arenas)
      {
	clib_mem_styled_newline (st, indent + 2);
	styled_text_add_marked (
	  st, ST_R_VALUE,
	  "numa %{%u%}: segments %{%u%}, used %{%U%}, free %{%U%}, slabs %{%lu%}, "
	  "empty slabs %{%U%}, large %{%U%}, huge %{%U%}",
	  as->numa_node, as->n_segs, format_memory_size, as->used_bytes, format_memory_size,
	  as->free_bytes, as->n_slabs, format_memory_size, as->empty_slab_bytes, format_memory_size,
	  as->large_bytes, format_memory_size, as->huge_bytes);
      }

  if (verbose > 1)
    {
      table_t t = {};

      vec_foreach (as, s.arenas)
	{
	  clib_mem_arena_class_table (as, s.n_classes, &t);
	  clib_mem_styled_table (st, indent + 2, &t, "numa %u size classes:", as->numa_node);
	}

      if (vec_len (s.caches))
	{
	  clib_mem_heap_cache_table (&s, &t);
	  clib_mem_styled_table (st, indent + 2, &t, "thread caches:");
	  clib_mem_heap_cache_class_table (&s, &t);
	  clib_mem_styled_table (st, indent + 2, &t, "cached objects by size:");
	}
    }

  if (verbose > 2)
    clib_mem_heap_styled_internals (st, heap, indent + 2);

  if (heap->traced)
    styled_text_add (st, "\n%U", format_clib_mem_trace, clib_mem_trace_get_main (), verbose);

  clib_mem_heap_stats_free (&s);
}

__clib_export u8 *
format_clib_mem_heap (u8 *s, va_list *va)
{
  clib_mem_heap_t *heap = va_arg (*va, clib_mem_heap_t *);
  int verbose = va_arg (*va, int);
  u32 indent = format_get_indent (s);
  styled_text_t st = {
    .output = ST_O_PLAIN,
  };
  u8 *t;

  /* starts at the column of s, so the lines below line up with it */
  styled_text_add (&st, "%U%T", format_white_space, indent, styled_format_clib_mem_heap, heap,
		   verbose);
  t = format (0, "%U", format_styled_text, &st);
  vec_add (s, t + indent, vec_len (t) - indent);
  vec_free (t);
  styled_text_free (&st);
  return s;
}

__clib_export __clib_flatten uword
clib_mem_get_heap_free_space (clib_mem_heap_t *h)
{
  uword total = (uword) h->n_blocks << CLIB_MEM_LOG2_BLOCK_SZ;
  return total - clib_mem_heap_used_bytes (h, 0) - clib_mem_heap_meta_bytes (h);
}

__clib_export u8 *
format_clib_mem_heap_name (u8 *s, va_list *va)
{
  clib_mem_heap_t *h = va_arg (*va, clib_mem_heap_t *);
  return format (s, "%s", h->name);
}
