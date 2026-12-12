/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Damjan Marion
 */

/* config.c: the YAML startup config, the sections of which are registered
   with VLIB_YAML_CONFIG. The legacy config is parsed by the config
   functions called from init.c. */

#include <vlib/vlib.h>

static clib_error_t *
vlib_config_error (char *file, clib_error_t *err)
{
  clib_error_t *e = clib_config_error_return ("%s: %v", file, err->what);

  clib_error_free (err);
  return e;
}

/* length of the parent key of r, 0 if it is a section of its own */
static u32
vlib_config_yaml_parent_len (vlib_config_function_runtime_t *r)
{
  const char *dot = strchr (r->name, '.');

  return dot ? dot - r->name : 0;
}

static int
vlib_config_yaml_key_is (u8 *key, const char *name, u32 len)
{
  return vec_len (key) == len && !memcmp (key, name, len);
}

static u32
vlib_config_yaml_node (clib_yaml_doc_t *d, vlib_config_function_runtime_t *r)
{
  const char *name = r->name;
  u32 plen = vlib_config_yaml_parent_len (r);
  clib_yaml_node_t *n;
  u8 *parent;
  u32 ni;

  if (!plen)
    return clib_yaml_map_get (d, d->root, (char *) name);

  parent = format (0, "%.*s%c", plen, name, 0);
  ni = clib_yaml_map_get (d, d->root, (char *) parent);
  vec_free (parent);
  if (ni == CLIB_YAML_INVALID_INDEX)
    return ni;
  n = clib_yaml_node (d, ni);
  if (n->type != CLIB_YAML_NODE_MAP)
    return CLIB_YAML_INVALID_INDEX;
  return clib_yaml_map_get (d, ni, (char *) name + plen + 1);
}

static clib_error_t *
vlib_config_yaml_section (vlib_main_t *vm, vlib_config_function_runtime_t *r)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  clib_yaml_doc_t *d = vgm->startup_config_doc;
  u32 node = CLIB_YAML_INVALID_INDEX;
  clib_error_t *err;

  if (d && d->root != CLIB_YAML_INVALID_INDEX)
    node = vlib_config_yaml_node (d, r);

  r->data = clib_mem_alloc (r->data_size);
  clib_memset (r->data, 0, r->data_size);

  err = clib_config_decode (r->fields, d, node, r->data);
  if (err)
    return vlib_config_error (vgm->startup_config_file, err);

  if (r->in_main_loop)
    {
      vec_add1 (vgm->config_main_loop_registrations, r);
      return 0;
    }

  if (r->main_loop_handler)
    vec_add1 (vgm->config_main_loop_registrations, r);

  /* errors of handlers are about the whole section */
  err = r->handler (vm, r->data);
  if (err)
    {
      clib_error_t *e =
	clib_config_error_return ("%s: %s: %v", vgm->startup_config_file, r->name, err->what);
      clib_error_free (err);
      return e;
    }
  return 0;
}

typedef struct
{
  uword size;
  clib_mem_page_sz_t page_size;
  u8 trace;
  u8 thread_cache;
  u8 return_pages;
  u8 transparent_hugepages;
  u8 populate;
  u8 intercept_malloc;
} vlib_main_heap_config_t;

typedef struct
{
  uword base_addr, max_size;
} vlib_dma_config_t;

typedef struct
{
  vlib_main_heap_config_t main_heap;
  vlib_dma_config_t dma;
  clib_mem_page_sz_t default_hugepage_size;
} vlib_memory_config_t;

static clib_config_field_t vlib_main_heap_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("size", vlib_main_heap_config_t, size, clib_config_type_size, .def = "1G",
		     .help = "size of the main heap"),
  CLIB_CONFIG_VALUE ("page-size", vlib_main_heap_config_t, page_size, clib_config_type_page_size,
		     .def = "default", .help = "page size of the main heap"),
  CLIB_CONFIG_VALUE ("trace", vlib_main_heap_config_t, trace, clib_config_type_bool,
		     .help = "trace allocations of the main heap, see show memory-trace"),
  CLIB_CONFIG_VALUE ("thread-cache", vlib_main_heap_config_t, thread_cache, clib_config_type_bool,
		     .def = "true", .help = "threads keep free objects, so they take no lock"),
  CLIB_CONFIG_VALUE ("return-pages", vlib_main_heap_config_t, return_pages, clib_config_type_bool,
		     .def = "true", .help = "pages of memory which is freed go back to the kernel"),
  CLIB_CONFIG_VALUE ("transparent-hugepages", vlib_main_heap_config_t, transparent_hugepages,
		     clib_config_type_bool, .def = "true",
		     .help = "densely used memory is collapsed to transparent hugepages"),
  CLIB_CONFIG_VALUE ("populate", vlib_main_heap_config_t, populate, clib_config_type_bool,
		     .help = "all pages are faulted in when VPP starts"),
  CLIB_CONFIG_VALUE ("intercept-malloc", vlib_main_heap_config_t, intercept_malloc,
		     clib_config_type_bool, .def = "true",
		     .help = "malloc and free of libraries use the main heap"));

static clib_config_field_t vlib_dma_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_VALUE ("base-addr", vlib_dma_config_t, base_addr, clib_config_type_uint,
		     .help = "virtual address the DMA memory is mapped at"),
  CLIB_CONFIG_VALUE ("max-size", vlib_dma_config_t, max_size, clib_config_type_size,
		     .help = "maximum size of the DMA memory"));

static clib_config_field_t vlib_memory_config_fields[] = CLIB_CONFIG_FIELDS (
  CLIB_CONFIG_SECTION ("main-heap", vlib_memory_config_t, main_heap, vlib_main_heap_config_fields,
		       .help = "the heap which most of the memory of VPP is allocated from"),
  CLIB_CONFIG_SECTION ("dma", vlib_memory_config_t, dma, vlib_dma_config_fields,
		       .help = "the physical memory which devices access with DMA"),
  CLIB_CONFIG_VALUE ("default-hugepage-size", vlib_memory_config_t, default_hugepage_size,
		     clib_config_type_page_size, .help = "hugepage size used by default"));

/* The memory section and the main core are needed before the main heap is
   created, by the program which creates it. The other sections are applied
   later, errors in the document are reported then. */
clib_error_t *
vlib_config_yaml_pre_heap (u8 *config, u32 len, vlib_config_pre_heap_t *c)
{
  vlib_memory_config_t mc = {};
  clib_error_t *err;
  clib_yaml_doc_t d;

  *c = (vlib_config_pre_heap_t) {
    .main_core = ~0,
    .main_heap_thread_cache = 1,
    .main_heap_return_pages = 1,
    .main_heap_transparent_hugepages = 1,
    .main_heap_intercept_malloc = 1,
  };

  if ((err = clib_yaml_parse (&d, config, len)))
    {
      clib_error_free (err);
      return 0;
    }

  err = clib_config_decode (vlib_memory_config_fields, &d, clib_yaml_map_get (&d, d.root, "memory"),
			    &mc);
  if (err == 0)
    {
      c->main_heap_size = mc.main_heap.size;
      c->main_heap_page_size = mc.main_heap.page_size;
      c->main_heap_thread_cache = mc.main_heap.thread_cache;
      c->main_heap_return_pages = mc.main_heap.return_pages;
      c->main_heap_transparent_hugepages = mc.main_heap.transparent_hugepages;
      c->main_heap_populate = mc.main_heap.populate;
      c->main_heap_intercept_malloc = mc.main_heap.intercept_malloc;
      c->default_hugepage_size = mc.default_hugepage_size;
      vlib_threads_config_pre_heap (&d, clib_yaml_map_get (&d, d.root, "threads"), &c->main_core,
				    &c->relative);
    }
  else
    {
      clib_error_t *e = clib_config_error_return ("memory: %v", err->what);

      clib_error_free (err);
      err = e;
    }

  clib_yaml_free (&d);
  return err;
}

/* the sizes of the heap were applied by vlib_config_yaml_pre_heap */
static clib_error_t *
vlib_memory_config_apply (vlib_main_t *vm, void *data)
{
  vlib_physmem_main_t *vpm = &vm->physmem_main;
  vlib_memory_config_t *c = data;

  vpm->base_addr = c->dma.base_addr;
  vpm->max_size = c->dma.max_size;
  if (c->main_heap.trace)
    clib_mem_trace (1);
  return 0;
}

VLIB_YAML_CONFIG (vlib_memory_yaml_config, "memory", .is_early = 1, .replaces = "memory,physmem",
		  .fields = vlib_memory_config_fields, .data_size = sizeof (vlib_memory_config_t),
		  .handler = vlib_memory_config_apply);

VLIB_REGISTER_LOG_CLASS (vlib_config_log, static) = {
  .class_name = "config",
};

static int
vlib_config_name_in (const char **names, const char *name)
{
  for (; names && *names; names++)
    if (!strcmp (*names, name))
      return 1;
  return 0;
}

/* 1 if the comma separated names of replaces include name */
static int
vlib_config_replaces (const char *replaces, const char *name)
{
  u32 len = strlen (name);

  if (!replaces)
    return 0;
  for (const char *p = replaces; *p;)
    {
      const char *end = strchr (p, ',');

      if (!end)
	end = p + strlen (p);
      if (end - p == len && !strncmp (p, name, len))
	return 1;
      p = *end ? end + 1 : end;
    }
  return 0;
}

/* all sections r is applied after are applied, also those which are applied
   before r */
static int
vlib_config_can_apply (vlib_config_function_runtime_t **regs, uword *applied,
		       vlib_config_function_runtime_t *r)
{
  for (u32 i = 0; i < vec_len (regs); i++)
    {
      if (clib_bitmap_get (applied, i))
	continue;
      if (vlib_config_name_in (r->apply_after, regs[i]->name) ||
	  vlib_config_name_in (regs[i]->apply_before, r->name))
	return 0;
    }
  return 1;
}

static uword
vlib_config_apply_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_function_runtime_t **regs = vgm->config_main_loop_registrations, *r;
  clib_error_t *err;
  uword *applied = 0;
  u32 *w;

  /* in the order of apply_after, the sections are few */
  while (clib_bitmap_count_set_bits (applied) < vec_len (regs))
    {
      uword n_applied = clib_bitmap_count_set_bits (applied);

      for (u32 i = 0; i < vec_len (regs); i++)
	{
	  r = regs[i];
	  if (clib_bitmap_get (applied, i) || !vlib_config_can_apply (regs, applied, r))
	    continue;

	  applied = clib_bitmap_set (applied, i, 1);
	  if (r->main_loop_handler)
	    err = r->main_loop_handler (vm, r->data);
	  else
	    err = r->handler (vm, r->data);
	  if (err)
	    {
	      vlib_log_err (vlib_config_log.class, "%s: %s: %v", vgm->startup_config_file, r->name,
			    err->what);
	      clib_error_free (err);
	    }
	}

      if (clib_bitmap_count_set_bits (applied) == n_applied)
	{
	  vlib_log_err (vlib_config_log.class,
			"%s: sections can not be ordered by apply_after and apply_before",
			vgm->startup_config_file);
	  break;
	}
    }
  clib_bitmap_free (applied);

  for (u32 i = 0; i < vec_len (regs); i++)
    if (regs[i]->late_handler && (err = regs[i]->late_handler (vm, regs[i]->data)))
      {
	vlib_log_err (vlib_config_log.class, "%s: %s: %v", vgm->startup_config_file, regs[i]->name,
		      err->what);
	clib_error_free (err);
      }
  vec_free (vgm->config_main_loop_registrations);

  vgm->config_applied = 1;
  vec_foreach (w, vgm->config_applied_waiters)
    vlib_process_signal_event (vm, *w, 0, 0);
  vec_free (vgm->config_applied_waiters);
  return 0;
}

VLIB_REGISTER_NODE (vlib_config_apply_node) = {
  .function = vlib_config_apply_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "config-apply",
  .process_log2_n_stack_bytes = 18,
};

__clib_export void
vlib_config_wait_until_applied (vlib_main_t *vm)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  uword *event_data = 0;

  if (vgm->config_applied)
    return;

  vec_add1 (vgm->config_applied_waiters, vlib_get_current_process_node_index (vm));
  vlib_process_wait_for_event (vm);
  vlib_process_get_events (vm, &event_data);
  vec_free (event_data);
}

clib_error_t *
vlib_config_yaml_call_registration (vlib_main_t *vm, vlib_config_function_runtime_t *r)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();

  if (hash_get (vgm->init_functions_called, r))
    return 0;
  hash_set1 (vgm->init_functions_called, r);

  if (vgm->startup_config_is_yaml && r->fields)
    {
      vlib_config_function_runtime_t *c;
      clib_error_t *err;

      /* sections of the same pass which r is applied after come first */
      for (c = vgm->config_function_registrations; c; c = c->next_registration)
	if (c->fields && c->is_early == r->is_early &&
	    (vlib_config_name_in (r->apply_after, c->name) ||
	     vlib_config_name_in (c->apply_before, r->name)))
	  if ((err = vlib_config_yaml_call_registration (vm, c)))
	    return err;

      return vlib_config_yaml_section (vm, r);
    }

  /* the sections of a YAML config replacing a legacy one are applied
     instead, also for those which call it to have it applied first */
  if (vgm->startup_config_is_yaml)
    {
      vlib_config_function_runtime_t *c;
      clib_error_t *err;
      int is_replaced = 0;

      for (c = vgm->config_function_registrations; c; c = c->next_registration)
	if (c->fields && vlib_config_replaces (c->replaces, r->name))
	  {
	    is_replaced = 1;
	    if ((err = vlib_config_yaml_call_registration (vm, c)))
	      return err;
	  }
      if (is_replaced)
	return 0;
    }
  return r->function (vm, &r->input);
}

/* a legacy section given in a YAML config, its settings may be in sections
   which replace it */
static clib_error_t *
vlib_config_yaml_legacy_error (clib_yaml_node_t *k, vlib_config_function_runtime_t *legacy)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_function_runtime_t *c;
  clib_error_t *err;
  u8 *s = 0;

  for (c = vgm->config_function_registrations; c; c = c->next_registration)
    if (c->fields && vlib_config_replaces (c->replaces, legacy->name))
      s = format (s, "%s%s", vec_len (s) ? ", " : "", c->name);

  if (s)
    err = clib_config_error_return (
      "%s: line %u column %u: '%v' is a section of a legacy config, its settings are in %v",
      vgm->startup_config_file, k->line, k->col, k->scalar, s);
  else
    err = clib_config_error_return (
      "%s: line %u column %u: section '%v' can not be given in a YAML config yet",
      vgm->startup_config_file, k->line, k->col, k->scalar);
  vec_free (s);
  return err;
}

/* Every section of the YAML config has to be known and has to have fields,
   the sections of plugins are known once the plugins are loaded. */
static clib_error_t *
vlib_config_yaml_check_sections (vlib_main_t *vm, clib_yaml_doc_t *d)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  clib_yaml_node_t *root;

  if (d->root == CLIB_YAML_INVALID_INDEX)
    return 0;

  root = clib_yaml_node (d, d->root);
  if (root->type == CLIB_YAML_NODE_SCALAR && vec_len (root->scalar) == 0)
    return 0;
  if (root->type != CLIB_YAML_NODE_MAP)
    return clib_config_error_return ("%s: line %u column %u: expected a mapping of sections",
				     vgm->startup_config_file, root->line, root->col);

  for (u32 i = 0; i < vec_len (root->pairs); i++)
    {
      clib_yaml_node_t *k = clib_yaml_node (d, root->pairs[i].key);
      vlib_config_function_runtime_t *c = vgm->config_function_registrations, *legacy = 0;
      u32 vi = root->pairs[i].value;
      clib_yaml_node_t *v;
      int is_parent = 0;

      for (; c; c = c->next_registration)
	{
	  u32 plen = vlib_config_yaml_parent_len (c);

	  if (plen && c->fields && vlib_config_yaml_key_is (k->scalar, c->name, plen))
	    is_parent = 1;
	  else if (!plen && vec_is_cstr (k->scalar, c->name))
	    {
	      if (c->fields)
		break;
	      legacy = c;
	    }
	}

      if (!c && !is_parent && legacy)
	return vlib_config_yaml_legacy_error (k, legacy);
      if (c)
	continue;
      if (!is_parent)
	return clib_config_error_return ("%s: line %u column %u: unknown section '%v'",
					 vgm->startup_config_file, k->line, k->col, k->scalar);

      /* the keys of the mapping are the sections under it */
      v = clib_yaml_node (d, vi);
      if (v->type == CLIB_YAML_NODE_SCALAR && vec_len (v->scalar) == 0)
	continue;
      if (v->type != CLIB_YAML_NODE_MAP)
	return clib_config_error_return ("%s: line %u column %u: %v: expected a mapping",
					 vgm->startup_config_file, v->line, v->col, k->scalar);

      for (u32 j = 0; j < vec_len (v->pairs); j++)
	{
	  clib_yaml_node_t *sk = clib_yaml_node (d, v->pairs[j].key);
	  u32 plen = vec_len (k->scalar);

	  for (c = vgm->config_function_registrations; c; c = c->next_registration)
	    if (c->fields && vlib_config_yaml_parent_len (c) == plen &&
		vlib_config_yaml_key_is (k->scalar, c->name, plen) &&
		vec_is_cstr (sk->scalar, c->name + plen + 1))
	      break;

	  if (c == 0)
	    return clib_config_error_return ("%s: line %u column %u: unknown section '%v.%v'",
					     vgm->startup_config_file, sk->line, sk->col, k->scalar,
					     sk->scalar);
	}
    }
  return 0;
}

clib_error_t *
vlib_call_all_yaml_config_functions (vlib_main_t *vm, int is_early)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_function_runtime_t *c;
  clib_error_t *error;
  clib_yaml_doc_t d;

  error = clib_yaml_parse (&d, vgm->startup_config, vec_len (vgm->startup_config));
  if (error)
    return vlib_config_error (vgm->startup_config_file, error);

  if (is_early && (error = vlib_config_yaml_check_sections (vm, &d)))
    goto done;

  vgm->startup_config_doc = &d;

  for (c = vgm->config_function_registrations; c; c = c->next_registration)
    {
      unformat_init (&c->input, 0, 0);

      if (is_early ^ c->is_early)
	continue;

      if ((error = vlib_config_yaml_call_registration (vm, c)))
	break;
    }

done:
  vgm->startup_config_doc = 0;
  clib_yaml_free (&d);
  return error;
}

/* the key of section r under its parent as a field, at offset 0 of the data
   of r; a single whole field is the value of the key */
static void
vlib_config_child_field (vlib_config_function_runtime_t *r, clib_config_field_t tf[2])
{
  if (r->fields->whole)
    {
      tf[0] = r->fields[0];
      tf[0].whole = 0;
    }
  else
    tf[0] = (clib_config_field_t) { .kind = CLIB_CONFIG_KIND_SECTION, .fields = r->fields };
  tf[0].name = r->name + vlib_config_yaml_parent_len (r) + 1;
  tf[1] = (clib_config_field_t) {};
}

/* the sections of the YAML config, in the order of registrations: r for a
   section of its own, or the first section under a parent and its name */
typedef struct
{
  vlib_config_function_runtime_t *r;
  u8 *parent;
} vlib_config_yaml_entry_t;

static vlib_config_yaml_entry_t *
vlib_config_yaml_entries (void)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_yaml_entry_t *entries = 0, *e;
  vlib_config_function_runtime_t *r;

  for (r = vgm->config_function_registrations; r; r = r->next_registration)
    {
      u32 plen = vlib_config_yaml_parent_len (r);
      int seen = 0;

      if (!r->fields)
	continue;
      if (plen)
	vec_foreach (e, entries)
	  if (e->parent && vlib_config_yaml_key_is (e->parent, r->name, plen))
	    seen = 1;
      if (seen)
	continue;

      vec_add2 (entries, e, 1);
      e->r = r;
      e->parent = plen ? format (0, "%.*s", plen, r->name) : 0;
    }
  return entries;
}

static void
vlib_config_yaml_entries_free (vlib_config_yaml_entry_t *entries)
{
  vlib_config_yaml_entry_t *e;

  vec_foreach (e, entries)
    vec_free (e->parent);
  vec_free (entries);
}

/* the fields of the sections under parent, for showing their schema, only
   those of the module if it is not 0 */
static clib_config_field_t *
vlib_config_parent_fields (u8 *parent, const char *module)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_function_runtime_t *r;
  clib_config_field_t *fields = 0, tf[2];

  for (r = vgm->config_function_registrations; r; r = r->next_registration)
    if (r->fields && vlib_config_yaml_parent_len (r) == vec_len (parent) &&
	vlib_config_yaml_key_is (parent, r->name, vec_len (parent)) &&
	(!module || clib_config_module_is (r, r->module, module)))
      {
	vlib_config_child_field (r, tf);
	vec_add1 (fields, tf[0]);
      }
  vec_add1 (fields, (clib_config_field_t) {});
  return fields;
}

/* 1 if a section which is a key of the mapping parent has a key which is set */
static int
vlib_config_parent_is_set (vlib_config_yaml_entry_t *e, int changed)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_function_runtime_t *r;
  clib_config_field_t tf[2];

  for (r = vgm->config_function_registrations; r; r = r->next_registration)
    {
      if (!r->data || vlib_config_yaml_parent_len (r) != vec_len (e->parent) ||
	  !vlib_config_yaml_key_is (e->parent, r->name, vec_len (e->parent)))
	continue;
      vlib_config_child_field (r, tf);
      if (clib_config_is_set (tf, r->data, changed))
	return 1;
    }
  return 0;
}

static clib_error_t *
show_config (vlib_main_t *vm, cli_ctx_t *ctx)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_yaml_entry_t *entries, *e;
  vlib_config_function_runtime_t *r;
  clib_config_field_t tf[2];
  styled_text_t st = {
    .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN,
  };
  int changed = !cli_flag (ctx, "all");

  if (!vgm->startup_config_is_yaml)
    return clib_error_return (0, "the startup config is not a YAML config");

  entries = vlib_config_yaml_entries ();
  vec_foreach (e, entries)
    {
      if (!e->parent)
	{
	  if (e->r->data && clib_config_is_set (e->r->fields, e->r->data, changed))
	    {
	      styled_text_add_role (&st, ST_R_HEADING, "%s", e->r->name);
	      styled_text_add (&st, ":\n%T\n", styled_format_clib_config, e->r->fields, e->r->data,
			       2, changed);
	    }
	  continue;
	}

      if (!vlib_config_parent_is_set (e, changed))
	continue;

      styled_text_add_role (&st, ST_R_HEADING, "%v", e->parent);
      styled_text_add (&st, ":");
      for (r = vgm->config_function_registrations; r; r = r->next_registration)
	{
	  if (!r->data || vlib_config_yaml_parent_len (r) != vec_len (e->parent) ||
	      !vlib_config_yaml_key_is (e->parent, r->name, vec_len (e->parent)))
	    continue;
	  vlib_config_child_field (r, tf);
	  if (clib_config_is_set (tf, r->data, changed))
	    styled_text_add (&st, "\n%T", styled_format_clib_config, tf, r->data, 2, changed);
	}
      styled_text_add (&st, "\n");
    }
  vlib_config_yaml_entries_free (entries);

  vlib_cli_output (vm, "%U", format_styled_text, &st);
  styled_text_free (&st);
  return 0;
}

VLIB_CLI_COMMAND (show_config_command, static) = {
  .path = "show config on-startup",
  .short_help = "Show the YAML startup config, the defaults only with all",
  .args = CLI_ARGS (CLI_FLAG ("all", .help = "also the keys which have their default value")),
  .handler = show_config,
};

static int
vlib_config_schema_is_shown (vlib_config_yaml_entry_t *e, char *section)
{
  if (!section)
    return 1;
  if (e->parent)
    return vec_is_cstr (e->parent, section);
  return !strcmp (section, e->r->name);
}

/* how the entry e is shown for the module: 0 not at all, 1 with all its keys
   as it is registered by the module, 2 only the variants and the extensions
   of the module in it. Everything is shown if module is 0. */
static int
vlib_config_schema_view (vlib_config_yaml_entry_t *e, const char *module)
{
  vlib_global_main_t *vgm = vlib_get_global_main ();
  vlib_config_function_runtime_t *r;

  if (!module)
    return 1;
  if (!e->parent)
    {
      if (clib_config_module_is (e->r, e->r->module, module))
	return 1;
      return clib_config_schema_has_module (e->r->fields, module) ? 2 : 0;
    }
  for (r = vgm->config_function_registrations; r; r = r->next_registration)
    if (r->fields && vlib_config_yaml_parent_len (r) == vec_len (e->parent) &&
	vlib_config_yaml_key_is (e->parent, r->name, vec_len (e->parent)) &&
	clib_config_module_is (r, r->module, module))
      return 1;
  return 0;
}

/* names of the sections of the YAML config, rebuilt when they are listed
   from the start, as plugins add sections */
static char **vlib_config_section_names;

static const char *
vlib_config_next_section_name (const cli_arg_t *a, u32 *iter, u32 *value, const char **help)
{
  if (*iter == 0)
    {
      vlib_config_yaml_entry_t *entries = vlib_config_yaml_entries (), *e;
      char **n;

      vec_foreach (n, vlib_config_section_names)
	vec_free (*n);
      vec_reset_length (vlib_config_section_names);
      vec_foreach (e, entries)
	vec_add1 (vlib_config_section_names,
		  (char *) (e->parent ? format (0, "%v%c", e->parent, 0) :
					format (0, "%s%c", e->r->name, 0)));
      vlib_config_yaml_entries_free (entries);
    }

  if (*iter >= vec_len (vlib_config_section_names))
    return 0;
  *value = *iter;
  return vlib_config_section_names[(*iter)++];
}

CLIB_CLI_TYPE (cli_type_config_section, static) = {
  .name = "section",
  .help = "section of the YAML config",
  .next_name = vlib_config_next_section_name,
  .parse = cli_names_parse,
  .complete = cli_names_complete,
};

/* names of the modules which registered sections, or variants and extensions
   of them, rebuilt like the names of the sections */
static char **vlib_config_module_names;

static const char *
vlib_config_next_module_name (const cli_arg_t *a, u32 *iter, u32 *value, const char **help)
{
  if (*iter == 0)
    {
      vlib_global_main_t *vgm = vlib_get_global_main ();
      vlib_config_function_runtime_t *r;
      char **n;

      vec_foreach (n, vlib_config_module_names)
	vec_free (*n);
      vec_reset_length (vlib_config_module_names);
      for (r = vgm->config_function_registrations; r; r = r->next_registration)
	if (r->fields)
	  {
	    clib_config_add_module (&vlib_config_module_names, r, r->module);
	    clib_config_schema_add_modules (r->fields, &vlib_config_module_names);
	  }
    }

  if (*iter >= vec_len (vlib_config_module_names))
    return 0;
  *value = *iter;
  return vlib_config_module_names[(*iter)++];
}

CLIB_CLI_TYPE (cli_type_config_module, static) = {
  .name = "module",
  .help = "module, i.e. a library or a plugin, which registers keys",
  .next_name = vlib_config_next_module_name,
  .parse = cli_names_parse,
  .complete = cli_names_complete,
};

/* a JSON Schema of the YAML config, e.g. for the YAML language server */
static clib_error_t *
show_config_schema_json (cli_ctx_t *ctx, char *section, char *module)
{
  vlib_config_yaml_entry_t *entries = vlib_config_yaml_entries (), *e;
  clib_json_text_t j;
  int any = 0;

  clib_json_init (&j);
  clib_json_add_object (&j, 0);
  clib_json_add_string (&j, "$schema", "http://json-schema.org/draft-07/schema#");
  clib_json_add_string (&j, "title", "VPP startup config");
  clib_json_add_string (&j, "type", "object");
  clib_json_add_false (&j, "additionalProperties");
  clib_json_add_object (&j, "properties");
  vec_foreach (e, entries)
    {
      if (!vlib_config_schema_is_shown (e, section) || !vlib_config_schema_view (e, module))
	continue;
      if (e->parent)
	{
	  clib_config_field_t *fields = vlib_config_parent_fields (e->parent, module);
	  u8 *name = format (0, "%v%c", e->parent, 0);

	  clib_config_schema_to_json (&j, (char *) name, fields);
	  vec_free (name);
	  vec_free (fields);
	}
      else
	clib_config_schema_to_json (&j, (char *) e->r->name, e->r->fields);
      any = 1;
    }
  clib_json_parent (&j);
  clib_json_parent (&j);
  vlib_config_yaml_entries_free (entries);

  if (!any)
    {
      clib_json_free (&j);
      return clib_error_return (0, "unknown section '%s'", section);
    }
  return cli_emit_object (ctx, &j, (cli_column_t[]) { {} });
}

static clib_error_t *
show_config_schema (vlib_main_t *vm, cli_ctx_t *ctx)
{
  char *section = 0, *module = 0;
  styled_text_t st = {
    .output = ctx->plain_text_only ? ST_O_PLAIN : ST_O_UNKNOWN,
    .width = ctx->terminal_width,
  };
  vlib_config_yaml_entry_t *entries, *e;

  if (cli_get (ctx, "section"))
    section = vlib_config_section_names[cli_index (ctx, "section")];
  if (cli_get (ctx, "module"))
    module = vlib_config_module_names[cli_index (ctx, "module")];
  if (cli_is_json (ctx))
    return show_config_schema_json (ctx, section, module);

  entries = vlib_config_yaml_entries ();
  vec_foreach (e, entries)
    {
      clib_config_field_t *fields = e->parent ? vlib_config_parent_fields (e->parent, module) : 0;
      int view = vlib_config_schema_view (e, module);
      clib_config_schema_opts_t opts = {
	.help = !cli_flag (ctx, "no-help"),
	.module = module,
	.owned = view == 1,
      };

      if (!vlib_config_schema_is_shown (e, section) || !view)
	{
	  vec_free (fields);
	  continue;
	}
      if (e->parent)
	styled_text_add_role (&st, ST_R_HEADING, "%v", e->parent);
      else
	styled_text_add_role (&st, ST_R_HEADING, "%s", e->r->name);
      styled_text_add (&st, ":\n  %T\n", styled_format_clib_config_schema,
		       fields ? fields : e->r->fields, &opts);
      vec_free (fields);
    }
  vlib_config_yaml_entries_free (entries);

  if (!vec_len (st.string))
    {
      if (module)
	return clib_error_return (0, "'%s' has no keys%s%s", module, section ? " in " : "",
				  section ? section : "");
      if (section)
	return clib_error_return (0, "unknown section '%s'", section);
    }

  vlib_cli_output (vm, "%U", format_styled_text, &st);
  styled_text_free (&st);
  return 0;
}

VLIB_CLI_COMMAND (show_config_schema_command, static) = {
  .path = "show config schema",
  .short_help = "Show the keys of the YAML startup config",
  .args = CLI_ARGS (CLI_VALUE ("section", cli_type_config_section, .flags = CLI_F_OPTIONAL,
			       .help = "only this section"),
		    CLI_OPT_KEYWORD ("module", cli_type_config_module,
				     .help = "only the keys which this module registers"),
		    CLI_FLAG ("no-help", .help = "do not show the help of the keys")),
  .handler = show_config_schema,
};
