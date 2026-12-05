.. _config_sections:

=====================================
Writing YAML config sections
=====================================

A section of the YAML startup config (see :ref:`config_yaml` for the user's
view) is declared as typed data. A schema describes which keys the section has
and which member of a C struct each fills, and the infrastructure decodes the
file into the struct and passes it to a handler. From that declaration you get:

* validation, with an error which names the key and gives the line and column
  of the value,
* the defaults of keys which are not given,
* ``show config schema`` with the types and help of the keys, and ``| json``
  as a JSON Schema for editors,
* ``show config on-startup``, which formats the struct back as YAML,
* ordering of sections which depend on each other.

The code is in three layers:

``src/vppinfra/yaml.[ch]``
   A strict parser of a subset of YAML 1.2. Unsupported features are errors,
   never silently misread. Scalars are not typed, the schema gives them meaning.

``src/vppinfra/config_schema.[ch]``
   The fields, the types and the decoder, the formatter and the JSON Schema
   writer. It knows nothing about VPP.

``src/vlib/config.c``, ``src/vlib/init.h``
   The registration of sections, the phases and ordering, and the ``show
   config`` commands.

The legacy config is not touched
================================

A section of the legacy startup config is parsed by a ``VLIB_CONFIG_FUNCTION``,
which is kept as it is. A YAML section is a separate registration with its own
struct, fields and handler, in the layer which owns the setting. The two
are not mixed: with a YAML config the legacy functions are not called for the
sections which are replaced, and the other legacy functions are called with
empty input, as when they are absent from a legacy config. Do not make a
legacy parser fill the struct of a YAML section, or move a legacy parser.

A first section
===============

.. code-block:: c

   typedef struct
   {
     u32 queue_size;
   } foo_config_t;

   static clib_config_field_t foo_config_fields[] = CLIB_CONFIG_FIELDS (
     CLIB_CONFIG_VALUE ("queue-size", foo_config_t, queue_size, clib_config_type_uint,
                        .def = "256", .min = 1, .help = "size of the queues"));

   static clib_error_t *
   foo_config_apply (vlib_main_t *vm, void *data)
   {
     foo_config_t *c = data;

     if (!is_pow2 (c->queue_size))
       return clib_error_return (0, "%u is not a power of 2", c->queue_size);

     foo_main.queue_size = c->queue_size;
     return 0;
   }

   VLIB_YAML_CONFIG (foo_yaml_config, "foo", .replaces = "foo-legacy",
                     .fields = foo_config_fields, .data_size = sizeof (foo_config_t),
                     .handler = foo_config_apply);

The section is the key ``foo`` of the file. The handler gets ``data_size``
zeroed bytes filled by the decoder, also when the key is absent from the
file, so the defaults are applied. The struct stays allocated, it is what
``show config on-startup`` shows, so the handler must not free it or the
vectors in it, and may keep pointers into it. Checks which depend on more than one key or on the state of VPP belong in the
handler, and the errors it returns are reported with the name of the section.

Names are written as the user writes them, with ``-`` and not ``_``.

Fields
======

A field is declared with one of the macros of ``config_schema.h``, which take
the struct, the member and options as ``.name = value``. The member
decides how big the value is, ``u8``, ``u16``, ``u32``, ``u64`` and ``uword``
members are all fine for ``clib_config_type_uint``.

``CLIB_CONFIG_VALUE (name, struct, member, type, ...)``
   A scalar parsed by ``type``. The types are ``uint``, ``range``, ``bool``,
   ``string`` (a ``u8 *`` vector), ``size`` (``512K``, ``2M``, ``1G``),
   ``page_size``, ``float``, ``enum`` (the names are ``.choices``), ``hex``,
   ``bitmap`` and ``cpu_list`` (a ``u32 *`` which keeps the order given). Modules add their own types, see below.

``CLIB_CONFIG_SECTION (name, struct, member, fields, ...)``
   A nested mapping decoded into a struct member.

``CLIB_CONFIG_LIST (name, struct, member, element, type, ...)``
   A sequence of scalars into a vector of ``element``.
   ``CLIB_CONFIG_LIST_OF_SECTIONS`` is a sequence of mappings.

``CLIB_CONFIG_MAP (name, struct, member, element, key_member, key_type, fields, ...)``
   A mapping of mappings into a vector of ``element``. The key of each entry
   is parsed by ``key_type`` into ``key_member``, with the ``.choices`` and the
   range of the map field. Use it for things which have an identity, e.g. a
   thread type, a plugin file or an SA id, instead of repeated keywords. If
   ``fields`` is a single ``.whole`` value, an entry is written as
   ``key: value``.

``CLIB_CONFIG_VARIANT`` and ``CLIB_CONFIG_EXTENSIONS``
   A key which selects one of the alternatives registered by modules, and keys
   added to a mapping by modules. Interfaces use both, see below.

Options of a field:

``.help``
   Shown by ``show config schema`` and in the JSON Schema. Always give it.

``.def``
   The default, written as it would be in the file, e.g. ``"256"`` or
   ``"default-hugepage"``. It is parsed like a given value, so a default which
   does not parse is an error at startup.

``.min``, ``.max``
   The range of an integer. ``.max == 0`` is the maximum of the member. For a
   map, the range of its keys.

``.required``
   The key has to be given.

``.absent_is_ones``
   If the key is not given, every byte of the member is set, e.g. ``~0``
   for "unset". Use it when 0 is a legal value and so can't mean unset.

``.whole``
   See ``CLIB_CONFIG_MAP``.

A type is a ``clib_config_type_t`` with a ``parse``, a ``format`` and, if the
value owns memory, a ``free`` function. ``vnet/ip/config_types.h`` has
the types of addresses, prefixes and ranges, and
``vnet/ethernet/config_types.h`` the MAC address. Declare one next to the
code which owns the value, e.g. the base64 key of WireGuard in
``wireguard_config.c``. Add a test if the type is not trivial.

Where a section is applied
==========================

The optional arguments of the registration say when:

``.is_early = 1``
   Applied as soon as the heap exists, before the plugins are loaded
   and the init functions are called. Anything which others read in their
   init functions is early, e.g. ``buffers``, ``threads`` or ``statistics``.

default
   Applied after the init functions, before the main loop starts, in the same
   place as the legacy config functions.

``.in_main_loop = 1``
   The section is decoded with the others at startup, so errors are found
   early, but the handler is called by a process once the main loop runs.
   Objects are created here: interfaces, routes, SAs and so on. Commands of
   ``cli: { exec: ... }`` run after all of them.

``.apply_after``, ``.apply_before``
   Names of sections which are applied before or after this one, in the same
   phase, e.g. ``.apply_after = (const char *[]){ "interfaces", 0 }`` for
   routes. Dependencies which are not between sections, e.g. an interface which
   needs its table, are done by ordering in the handler.

``.late_handler``
   Of a section applied in the main loop: called with the same data after the
   handlers of all sections were called. A section which creates tables
   before the interfaces and adds routes after them and after the tunnels of
   the other sections has both, e.g. ``router``.

Errors of sections which are decoded at startup stop VPP. An error of a handler
in the main loop is logged, ``show logging``, and the other sections go on.

Nested keys and replacing legacy sections
==========================================

A name with a dot, e.g. ``"api.trace"``, makes the section the key ``trace`` of
the mapping ``api``, which is shared with other sections, e.g. ``api.socket``
and ``api.memory-size`` in ``src/vlib/api/config.c``. Keys of a shared mapping which
nobody registered are errors, and ``show config schema`` shows the mapping as
one section.

``.replaces = "<legacy name>"`` names the legacy section which the section
stands in for. With a YAML config the legacy function is not called,
a section can replace one that several sections took the settings of, e.g.
``unix`` is replaced by ``cli`` and ``process``. If the user gives the legacy
name in a YAML file, the error names the sections which replace it. A legacy
function which a YAML config does not replace gets empty input.

``show config schema module <name>`` shows what a module registers. The module
of a section or of a variant is the shared object which contains it, e.g.
``vlib`` or ``bfd``. A library which has several parts, e.g. ``vnet``, gives
the module of a registration with ``.module = "ip4"``.

A legacy config function can be called by another function with
``vlib_call_config_function (vm, unix_config)``. In a YAML config this
calls the sections which replace it.

Settings needed before the heap
===============================

The size of the main heap, the page size and the main core are needed
before the heap exists, so before any section can be applied.
``vlib_config_yaml_pre_heap ()`` in ``src/vlib/config.c`` decodes the ``memory``
section and the ``threads`` section, and ``src/vpp/vnet/main.c`` calls it before it
creates the heap. The sections are decoded again and applied later like the
others. Settings of a section which the heap does not depend on, e.g.
``memory.main-heap.trace``, are applied by its handler.

Interfaces
==========

``src/vnet/interface/config.[ch]`` implements the ``interfaces`` section. An
interface is keyed by its name. Types of interfaces and the keys which
features add to interfaces are registered by the modules which own them.

A type is created with ``VNET_INTERFACE_CONFIG_TYPE``. The fields are given
under a key named after the type, so the types do not share a namespace of keys,
and the key is required if one of the fields is:

.. code-block:: c

   VNET_INTERFACE_CONFIG_TYPE (foo_if_config_type) = {
     .name = "foo",
     .help = "foo tunnel",
     .fields = foo_if_config_fields,
     .data_size = sizeof (foo_if_config_t),
     .opaque = foo_if_config_create,
   };

The create function gets the name, the decoded struct and returns the
``sw_if_index``. VPP renames the interface to the key if it was created with
another name, and the common keys (``state``, ``max-frame-size``, ``vrf``,
``ip4``, ``ip6``) are applied by the infrastructure.

A key which attaches a feature to an interface of any type is a
``VNET_INTERFACE_CONFIG_EXTENSION``, with an apply function instead of
create. Extensions are applied after the frame size and before the state. Examples are
``ipsec-spd`` or ``soft-rss``. Settings of a plugin which are global to the
plugin are a section of their own, e.g. ``snort: { instances: ... }``, and the
settings of an interface for the plugin are an extension.

Testing
=======

* ``src/vppinfra/test_yaml.c`` has the parser tests, with the expectations taken
  from a full YAML parser, and ``test_config_schema.c`` has the types, the
  decoder, the formatter and the JSON Schema. Build them with the vppinfra
  library, e.g.

  .. code-block:: console

     $ clang -DCLIB_DEBUG -Isrc -ICMakeFiles -g -O0 -Wall -fsanitize=address \
         src/vppinfra/test_config_schema.c -o test_config_schema \
         -Llib/x86_64-linux-gnu -lvppinfra -Wl,-rpath,$PWD/lib/x86_64-linux-gnu
     $ ./test_config_schema

* ``test/test_yaml_config.py`` starts VPP with a YAML file and checks the
  result with CLI commands, and starts it with wrong files to check the
  errors. The other tests use the legacy config. Add the section to the
  file and a test method, run it with ``ninja test-yaml_config``. The test
  of a section of a plugin is in the test file of the plugin, e.g.
  ``test/test_bfd.py``, in a class derived from ``VppYamlTestCase`` of
  ``test/vpp_yaml_testcase.py``, which starts VPP with the sections which
  every test needs and the ones which ``yaml_sections ()`` returns.
* Start VPP with a file containing the section, look at ``show config
  on-startup`` and at ``show config schema <section>``, and give a value
  which is wrong to see the error.
* Check the schema with ``show config schema | json`` and a JSON Schema
  checker, e.g. ``python3 -m jsonschema``. ``example.yaml`` has to pass.
* Add the section to ``example.yaml``, which is kept as the documentation of
  all keys.
