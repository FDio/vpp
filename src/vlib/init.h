/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2008 Eliot Dresselhaus
 */

/* init.h: mechanism for functions to be called at init/exit. */

#ifndef included_vlib_init_h
#define included_vlib_init_h

#include <vppinfra/error.h>
#include <vppinfra/format.h>
#include <vppinfra/hash.h>
#include <vppinfra/config_schema.h>

/* Init/exit functions: called at start/end of main routine.  Init
   functions are typically used to register and setup packet
   processing nodes.  */

typedef clib_error_t *(vlib_init_function_t) (struct vlib_main_t * vm);

typedef struct _vlib_init_function_list_elt
{
  struct _vlib_init_function_list_elt *next_init_function;
  vlib_init_function_t *f;
  char *name;
  char **runs_before;
  char **runs_after;
  char **init_order;
} _vlib_init_function_list_elt_t;

/* Configuration functions: called with configuration input just before
   main polling loop starts. */
typedef clib_error_t *(vlib_config_function_t) (struct vlib_main_t * vm,
						unformat_input_t * input);

/* Called with the struct which the section of a YAML config was decoded
   into, see vppinfra/config_schema.h. */
typedef clib_error_t *(vlib_config_handler_t) (struct vlib_main_t *vm, void *data);

typedef struct vlib_config_function_runtime_t
{
  /* Function to call.  Set to null once function has already been called. */
  vlib_config_function_t *function;

  /* Input for function. */
  unformat_input_t input;

  /* next config function registration */
  struct vlib_config_function_runtime_t *next_registration;

  /* To be invoked as soon as the clib heap is available */
  u8 is_early;

  /* the handler of the YAML section is called from a process once the main
     loop runs, e.g. to create interfaces; the section is decoded with the
     others, so errors in it are found at startup */
  u8 in_main_loop;

  /* names of YAML sections applied before this one, e.g.
     .apply_after = (const char *[]){ "interfaces", 0 }, and after it; only
     sections applied at the same time, early or in the main loop, are
     ordered */
  const char **apply_after;
  const char **apply_before;

  /* Name used to distinguish input on command line; of a YAML section its
     key, "parent.key" for a key of a mapping shared with other sections,
     e.g. "api.trace" */
  char name[32];

  /* Section of a YAML config: it is decoded with fields into data_size
     bytes, which are passed to handler. Legacy sections have a function
     instead. */
  const clib_config_field_t *fields;
  u32 data_size;
  vlib_config_handler_t *handler;

  /* of a section which is applied at startup: also called once the main loop
     runs, e.g. to create objects which need the interfaces' tables; the
     section is then ordered by apply_after and apply_before like those of
     in_main_loop */
  vlib_config_handler_t *main_loop_handler;

  /* of a section applied in the main loop: called with the same data once
     the handlers of all sections were called, e.g. to add routes which need
     the interfaces and the tunnels of the other sections */
  vlib_config_handler_t *late_handler;

  /* the legacy sections, separated by commas, which this YAML section
     replaces, their functions are not called with a YAML config, those
     which call them get this section */
  const char *replaces;

  /* name of the module of a YAML section if it is not the shared object it
     is in, e.g. "ip4" of a section in libvnet, see show config schema */
  const char *module;

  /* the decoded section, kept for showing the config */
  void *data;
} vlib_config_function_runtime_t;

#define VLIB_REMOVE_FROM_LINKED_LIST(first,p,next)              \
{                                                               \
  ASSERT (first);                                               \
  if (first == p)                                               \
      first = (p)->next;                                        \
  else                                                          \
    {                                                           \
      __typeof__ (p) current = first;                           \
      while (current->next)                                     \
	{                                                       \
	  if (current->next == p)                               \
	    {                                                   \
	      current->next = current->next->next;              \
	      break;                                            \
	    }                                                   \
	  current = current->next;                              \
	}                                                       \
      ASSERT (current);                                         \
    }                                                           \
}

#define _VLIB_INIT_FUNCTION_SYMBOL(x, type)	\
  _vlib_##type##_function_##x

#define VLIB_INIT_FUNCTION_SYMBOL(x)		\
  _VLIB_INIT_FUNCTION_SYMBOL(x, init)
#define VLIB_MAIN_LOOP_ENTER_FUNCTION_SYMBOL(x)		\
  _VLIB_INIT_FUNCTION_SYMBOL(x, main_loop_enter)
#define VLIB_MAIN_LOOP_EXIT_FUNCTION_SYMBOL(x)	\
  _VLIB_INIT_FUNCTION_SYMBOL(x, main_loop_exit)
#define VLIB_CONFIG_FUNCTION_SYMBOL(x)		\
  _VLIB_INIT_FUNCTION_SYMBOL(x, config)

/* Declaration is global (e.g. not static) so that init functions can
   be called from other modules to resolve init function depend. */

#ifndef CLIB_MARCH_VARIANT
#define VLIB_DECLARE_INIT_FUNCTION(x, tag)                                    \
  vlib_init_function_t *_VLIB_INIT_FUNCTION_SYMBOL (x, tag) = x;              \
  static void __vlib_add_##tag##_function_##x (void)                          \
    __attribute__ ((__constructor__));                                        \
  static _vlib_init_function_list_elt_t _vlib_init_function_##tag##_##x;      \
  static void __vlib_add_##tag##_function_##x (void)                          \
  {                                                                           \
    vlib_global_main_t *vgm = vlib_get_global_main ();                        \
    _vlib_init_function_##tag##_##x.next_init_function =                      \
      vgm->tag##_function_registrations;                                      \
    vgm->tag##_function_registrations = &_vlib_init_function_##tag##_##x;     \
    _vlib_init_function_##tag##_##x.f = &x;                                   \
    _vlib_init_function_##tag##_##x.name = #x;                                \
  }                                                                           \
  static void __vlib_rm_##tag##_function_##x (void)                           \
    __attribute__ ((__destructor__));                                         \
  static void __vlib_rm_##tag##_function_##x (void)                           \
  {                                                                           \
    vlib_global_main_t *vgm = vlib_get_global_main ();                        \
    _vlib_init_function_list_elt_t *this, *prev;                              \
    this = vgm->tag##_function_registrations;                                 \
    if (this == 0)                                                            \
      return;                                                                 \
    if (this->f == &x)                                                        \
      {                                                                       \
	vgm->tag##_function_registrations = this->next_init_function;         \
	return;                                                               \
      }                                                                       \
    prev = this;                                                              \
    this = this->next_init_function;                                          \
    while (this)                                                              \
      {                                                                       \
	if (this->f == &x)                                                    \
	  {                                                                   \
	    prev->next_init_function = this->next_init_function;              \
	    return;                                                           \
	  }                                                                   \
	prev = this;                                                          \
	this = this->next_init_function;                                      \
      }                                                                       \
  }                                                                           \
  static _vlib_init_function_list_elt_t _vlib_init_function_##tag##_##x
#else
/* create unused pointer to silence compiler warnings and get whole
   function optimized out */
#define VLIB_DECLARE_INIT_FUNCTION(x, tag)                      \
static __clib_unused void * __clib_unused_##tag##_##x = x
#endif

#define VLIB_INIT_FUNCTION(x) VLIB_DECLARE_INIT_FUNCTION(x,init)
#define VLIB_WORKER_INIT_FUNCTION(x) VLIB_DECLARE_INIT_FUNCTION(x,worker_init)
#define VLIB_NUM_WORKERS_CHANGE_FN(x)                                         \
  VLIB_DECLARE_INIT_FUNCTION (x, num_workers_change)

#define VLIB_MAIN_LOOP_ENTER_FUNCTION(x) \
  VLIB_DECLARE_INIT_FUNCTION(x,main_loop_enter)
#define VLIB_MAIN_LOOP_EXIT_FUNCTION(x) \
VLIB_DECLARE_INIT_FUNCTION(x,main_loop_exit)

#ifndef CLIB_MARCH_VARIANT
/* The optional arguments are more initializers of the registration, e.g.
   .fields, .data_size and .handler of a section which can be given in a
   YAML config. */
#define _VLIB_CONFIG_REGISTRATION(x, ...)                                                          \
  vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (x);                                  \
  static void __vlib_add_config_function_##x (void) __attribute__ ((__constructor__));             \
  static void __vlib_add_config_function_##x (void)                                                \
  {                                                                                                \
    vlib_global_main_t *vgm = vlib_get_global_main ();                                             \
    VLIB_CONFIG_FUNCTION_SYMBOL (x).next_registration = vgm->config_function_registrations;        \
    vgm->config_function_registrations = &VLIB_CONFIG_FUNCTION_SYMBOL (x);                         \
  }                                                                                                \
  static void __vlib_rm_config_function_##x (void) __attribute__ ((__destructor__));               \
  static void __vlib_rm_config_function_##x (void)                                                 \
  {                                                                                                \
    vlib_global_main_t *vgm = vlib_get_global_main ();                                             \
    vlib_config_function_runtime_t *p = &VLIB_CONFIG_FUNCTION_SYMBOL (x);                          \
    VLIB_REMOVE_FROM_LINKED_LIST (vgm->config_function_registrations, p, next_registration);       \
  }                                                                                                \
  vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (x) = { __VA_ARGS__ }

#define VLIB_CONFIG_FUNCTION(x, n, ...)                                                            \
  _VLIB_CONFIG_REGISTRATION (x, .name = n, .function = x, .is_early = 0, __VA_ARGS__)

/* A section which can only be given in a YAML config, x names the
   registration: VLIB_YAML_CONFIG (foo_config, "foo", .fields = ...) */
#define VLIB_YAML_CONFIG(x, n, ...) _VLIB_CONFIG_REGISTRATION (x, .name = n, __VA_ARGS__)
#else
/* create unused pointer to silence compiler warnings and get whole
   function optimized out */
#define VLIB_CONFIG_FUNCTION(x, n, ...)                                                            \
  static __clib_unused vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (                \
    __clib_unused_##x) = { .name = n, .function = x, .is_early = 0, __VA_ARGS__ }
#define VLIB_YAML_CONFIG(x, n, ...)                                                                \
  static __clib_unused vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (                \
    __clib_unused_##x) = { .name = n, __VA_ARGS__ }
#endif

#ifndef CLIB_MARCH_VARIANT
#define VLIB_EARLY_CONFIG_FUNCTION(x, n, ...)                                                      \
  vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (x);                                  \
  static void __vlib_add_config_function_##x (void) __attribute__ ((__constructor__));             \
  static void __vlib_add_config_function_##x (void)                                                \
  {                                                                                                \
    vlib_global_main_t *vgm = vlib_get_global_main ();                                             \
    VLIB_CONFIG_FUNCTION_SYMBOL (x).next_registration = vgm->config_function_registrations;        \
    vgm->config_function_registrations = &VLIB_CONFIG_FUNCTION_SYMBOL (x);                         \
  }                                                                                                \
  static void __vlib_rm_config_function_##x (void) __attribute__ ((__destructor__));               \
  static void __vlib_rm_config_function_##x (void)                                                 \
  {                                                                                                \
    vlib_global_main_t *vgm = vlib_get_global_main ();                                             \
    vlib_config_function_runtime_t *p = &VLIB_CONFIG_FUNCTION_SYMBOL (x);                          \
    VLIB_REMOVE_FROM_LINKED_LIST (vgm->config_function_registrations, p, next_registration);       \
  }                                                                                                \
  vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (                                     \
    x) = { .name = n, .function = x, .is_early = 1, __VA_ARGS__ }
#else
/* create unused pointer to silence compiler warnings and get whole
   function optimized out */
#define VLIB_EARLY_CONFIG_FUNCTION(x, n, ...)                                                      \
  static __clib_unused vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (                \
    __clib_unused_##x) = { .name = n, .function = x, .is_early = 1, __VA_ARGS__ }
#endif

/* Call given init function: used for init function dependencies. */
#define vlib_call_init_function(vm, x)                                        \
  ({                                                                          \
    vlib_global_main_t *vgm = &vlib_global_main;                              \
    extern vlib_init_function_t *VLIB_INIT_FUNCTION_SYMBOL (x);               \
    vlib_init_function_t *_f = VLIB_INIT_FUNCTION_SYMBOL (x);                 \
    clib_error_t *_error = 0;                                                 \
    if (!hash_get (vgm->init_functions_called, _f))                           \
      {                                                                       \
	hash_set1 (vgm->init_functions_called, _f);                           \
	_error = _f (vm);                                                     \
      }                                                                       \
    _error;                                                                   \
  })

/* Don't call given init function: used to suppress parts of the netstack */
#define vlib_mark_init_function_complete(vm, x)                               \
  ({                                                                          \
    vlib_global_main_t *vgm = &vlib_global_main;                              \
    extern vlib_init_function_t *VLIB_INIT_FUNCTION_SYMBOL (x);               \
    vlib_init_function_t *_f = VLIB_INIT_FUNCTION_SYMBOL (x);                 \
    hash_set1 (vgm->init_functions_called, _f);                               \
  })

#define vlib_call_post_graph_init_function(vm, x)                             \
  ({                                                                          \
    vlib_global_main_t *vgm = &vlib_global_main;                              \
    extern vlib_init_function_t *VLIB_POST_GRAPH_INIT_FUNCTION_SYMBOL (x);    \
    vlib_init_function_t *_f = VLIB_POST_GRAPH_INIT_FUNCTION_SYMBOL (x);      \
    clib_error_t *_error = 0;                                                 \
    if (!hash_get (vgm->init_functions_called, _f))                           \
      {                                                                       \
	hash_set1 (vgm->init_functions_called, _f);                           \
	_error = _f (vm);                                                     \
      }                                                                       \
    _error;                                                                   \
  })

/* Calls the config function x unless it was called already, with the
   legacy or the YAML config: used for config function dependencies. */
#define vlib_call_config_function(vm, x)                                                           \
  ({                                                                                               \
    extern vlib_config_function_runtime_t VLIB_CONFIG_FUNCTION_SYMBOL (x);                         \
    vlib_call_config_registration (vm, &VLIB_CONFIG_FUNCTION_SYMBOL (x));                          \
  })

#define vlib_call_main_loop_enter_function(vm, x)                             \
  ({                                                                          \
    vlib_global_main_t *vgm = &vlib_global_main;                              \
    extern vlib_init_function_t *VLIB_MAIN_LOOP_ENTER_FUNCTION_SYMBOL (x);    \
    vlib_init_function_t *_f = VLIB_MAIN_LOOP_ENTER_FUNCTION_SYMBOL (x);      \
    clib_error_t *_error = 0;                                                 \
    if (!hash_get (vgm->init_functions_called, _f))                           \
      {                                                                       \
	hash_set1 (vgm->init_functions_called, _f);                           \
	_error = _f (vm);                                                     \
      }                                                                       \
    _error;                                                                   \
  })

/* External functions. */
clib_error_t *vlib_call_all_init_functions (struct vlib_main_t *vm);
clib_error_t *vlib_call_all_config_functions (struct vlib_main_t *vm,
					      unformat_input_t * input,
					      int is_early);
clib_error_t *vlib_call_config_registration (struct vlib_main_t *vm,
					     vlib_config_function_runtime_t *r);
/* config.c */
clib_error_t *vlib_config_yaml_call_registration (struct vlib_main_t *vm,
						  vlib_config_function_runtime_t *r);
clib_error_t *vlib_call_all_yaml_config_functions (struct vlib_main_t *vm, int is_early);
/* waits in a process until the sections of the YAML config which are applied
   in the main loop are applied */
void vlib_config_wait_until_applied (struct vlib_main_t *vm);
clib_error_t *vlib_call_all_main_loop_enter_functions (struct vlib_main_t
						       *vm);
clib_error_t *vlib_call_all_main_loop_exit_functions (struct vlib_main_t *vm);
clib_error_t *
vlib_call_init_exit_functions (struct vlib_main_t *vm,
			       _vlib_init_function_list_elt_t **headp,
			       int call_once, int is_global);
clib_error_t *
vlib_call_init_exit_functions_no_sort (struct vlib_main_t *vm,
				       _vlib_init_function_list_elt_t **headp,
				       int call_once, int is_global);
clib_error_t *vlib_sort_init_exit_functions (_vlib_init_function_list_elt_t
					     **);
#define foreach_vlib_module_reference		\
  _ (node_cli)					\
  _ (trace_cli)

/* Dummy function to get node_cli.c linked in. */
#define _(x) void vlib_##x##_reference (void);
foreach_vlib_module_reference
#undef _
#define VLIB_INITS(...)  (char*[]) { __VA_ARGS__, 0}
  /* settings of a YAML config needed before the main heap is created */
  typedef struct
{
  uword main_heap_size;
  clib_mem_page_sz_t main_heap_page_size, default_hugepage_size;
  u32 main_core;
  u8 relative;
  u8 main_heap_thread_cache : 1;
  u8 main_heap_return_pages : 1;
  u8 main_heap_transparent_hugepages : 1;
  u8 main_heap_populate : 1;
  u8 main_heap_intercept_malloc : 1;
} vlib_config_pre_heap_t;

clib_error_t *vlib_config_yaml_pre_heap (u8 *config, u32 len, vlib_config_pre_heap_t *c);

#endif /* included_vlib_init_h */
