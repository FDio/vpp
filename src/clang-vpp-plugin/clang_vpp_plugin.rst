.. SPDX-License-Identifier: Apache-2.0
.. Copyright (c) 2026 Damjan Marion

.. _clang_vpp_plugin:

================
Clang VPP Plugin
================

Some mistakes are invisible to the compiler: format and unformat functions read
their arguments with ``va_arg ()``, which it cannot match against the arguments
passed by the caller, and the vector, pool and hash macros take pointers to any
type. VPP comes with a clang plugin, found in ``src/clang-vpp-plugin``, which
checks them while the code is compiled. Its findings are errors which start
with ``[clang-vpp:<check>]``, so they fail the build.

The checks, listed with the name used in their errors:

* ``format``: `Format Checker`_, arguments which don't match the format string
  or what a format function reads

  * format function which doesn't read all of its arguments on every path
  * argument whose type or size doesn't match its conversion
  * more or fewer arguments than conversions, unknown conversions
  * leaked vector made by ``format ()`` in an argument list
  * arguments of ``%U`` which don't match what the function reads

* ``unformat``: `Unformat Checker`_, the same for ``unformat ()``, where a
  mismatch can corrupt memory

  * unformat function which doesn't read all of its arguments on every path
    which succeeds
  * argument which isn't a pointer, or points to the wrong type or size
  * more or fewer arguments than conversions
  * arguments of ``%U`` which don't match what the function reads

* ``vec``: `Vector Checker`_, arguments which aren't vectors, or have elements
  of different sizes

  * ``vec_append ()``, ``vec_prepend ()`` or ``vec_is_equal ()`` on vectors
    with different element sizes
  * array, string literal or address of a variable used as a vector

* ``hash``: `Hash Checker`_, hash keys which point to local variables

  * ``hash_set_mem ()`` or ``hash_set1_mem ()`` with a key in a local variable

* ``foreach``: `Foreach Checker`_, changes to a vector, pool or hash inside a
  loop over it

  * adding or removing elements of a vector, or freeing it, in a vector loop
  * ``pool_get ()``, ``pool_alloc ()`` or freeing in a pool loop
  * adding or removing a key, or freeing, in a hash loop

* ``stale``: `Stale Pointer Checker`_, element pointers used after their vector
  or pool may have moved

  * local element pointer read after its vector or pool grew or was freed

* ``error``: `Error Checker`_, ignored ``clib_error_t *`` results

  * call which drops the returned error

* ``pool``: `Pool Checker`_, vector operations on pools

  * vector loop which also visits free elements
  * ``vec_free ()`` which leaks the pool state
  * adding to a pool without ``pool_get ()``, which bypasses the free list
  * inserting or deleting, which moves pool elements

* ``c-string``: `C String Checker`_, vectors without a terminating zero used as
  strings

  * ``%s`` argument made by ``format ()`` or by ``%v`` of ``unformat ()``

* ``leak``: `Leak Checker`_, memory held by a local variable which isn't freed

  * vector, pool, hash, bitmap or unformat input not freed on some path
  * local variable which gets a new value while it still holds memory

* ``union-init``: `Union Init Checker`_, unions partly set by an initializer

  * initializer of a local union which names a member that a larger member
    extends

The plugin is built and used when VPP is compiled with clang 14 or newer, also
for another target such as ``./configure -p octeon10``, and the clang and LLVM
development headers of the same version as the compiler are installed, for
example on Ubuntu:

.. code-block:: console

   $ sudo apt-get install libclang-21-dev llvm-21-dev

The checks are enabled by default. To turn them off, set the cmake option
``VPP_CLANG_PLUGIN`` in a configured build directory:

.. code-block:: console

   $ cmake -DVPP_CLANG_PLUGIN=OFF <build directory>

The configure step prints ``VPP clang checks disabled`` if the headers are
missing or clang is older than 14, and the checks are silently skipped when the
compiler is not clang.
All checks run on all C code.

To see all findings without failing the build, for example while fixing them,
set ``CLANG_VPP_WARN_ONLY=1`` in the environment of the build. The findings are
then warnings, which don't fail the build, also not with ``-Werror``:

.. code-block:: console

   $ CLANG_VPP_WARN_ONLY=1 ninja

The plugin sees one source file at a time, so a function used with ``%U`` is
checked against its caller only when its body is in the same translation unit,
or its declaration lists what it reads. The annotations of `Annotations`_ tell
the checks what functions defined in other files do.

Format Checker
--------------

The format checker looks at format functions, which are all functions of the
form ``u8 *format_xxx (u8 *s, va_list *args)``, and at calls of ``format ()``,
``fformat ()``, ``vlib_cli_output ()``, ``vlib_log ()``, ``clib_warning ()``,
``clib_error ()``, ``clib_error_return ()`` and the macros related to them.

Format functions
^^^^^^^^^^^^^^^^

A format function has to read the same arguments on every path, otherwise the
conversions which follow its ``%U`` read wrong arguments.

``<function> returns before reading all of its arguments``

.. code-block:: c

   u32 id;
   int verbose = va_arg (*args, int);

   if (!verbose)
     return s; /* id is not read */

   id = va_arg (*args, u32);

``<function> reads an argument only on some paths``

.. code-block:: c

   int verbose = va_arg (*args, int);

   if (verbose)
     s = format (s, "%u", va_arg (*args, u32));

In both cases read all arguments at the top of the function, before the first
branch.

Conversions
^^^^^^^^^^^

Arguments have to match the format string. Here ``x`` is ``u32``, ``w`` is
``uword``, ``f`` is ``f32``, ``v`` is ``u32 *`` and ``buf`` is an array of
``char``:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Call
     - Error
   * - ``format (s, "%d", w)``
     - ``%d reads 4 bytes, argument is 8 byte uword``
   * - ``format (s, "%lu", x)``
     - ``%lu reads 8 bytes, argument is 4 byte u32``
   * - ``format (s, "%u", f)``
     - ``%u reads an integer, double is passed``
   * - ``format (s, "%f", x)``
     - ``%f reads f64, u32 is passed``
   * - ``format (s, "%s", x)``
     - ``%s reads a pointer, u32 is passed``
   * - ``format (s, "%s", 0)``
     - ``%s reads a pointer, pass NULL instead of 0``
   * - ``format (s, "%s", v)``
     - ``%s reads bytes, argument is u32 *``
   * - ``format (s, "%v", buf)``
     - ``%v argument is an array, not a vector``
   * - ``format (s, "%u %u", x)``
     - ``more conversions than arguments``
   * - ``format (s, "%u", x, x)``
     - ``more arguments than conversions``
   * - ``format (s, "%zu", w)``
     - ``unknown conversion %z``

Without a length modifier an integer conversion reads an ``int``. Use ``%wu``
for ``uword``, ``%lu`` for ``long`` and ``%llu`` for ``long long``. Integers
and pointers of the same size are accepted for each other.

Leaked vectors
^^^^^^^^^^^^^^

``<conversion> argument is a new vector from format (), which is leaked``

Nothing can free a vector which is made in the argument list of another call.
Keep it in a variable and free it, or use ``%U``.

.. code-block:: c

   clib_warning ("%v", format (0, "%u", id));

Arguments of %U
^^^^^^^^^^^^^^^

The arguments which follow ``%U`` have to match what the function reads. The
examples below use this function:

.. code-block:: c

   u8 *
   format_foo (u8 *s, va_list *args)
   {
     u32 id = va_arg (*args, u32);
     char *name = va_arg (*args, char *);

     return format (s, "%u %s", id, name);
   }

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Call
     - Error
   * - ``format (s, "%U")``
     - ``%U without a function argument``
   * - ``format (s, "%U", format_foo, id)``
     - ``format_foo reads 2 arguments, only 1 passed``
   * - ``format (s, "%U", format_foo, big, "x")``
     - ``format_foo reads argument 1 as u32, u64 is passed``
   * - ``format (s, "%U", format_foo, id, 0)``
     - ``format_foo reads argument 2 as a pointer, pass NULL instead of 0``

Integers, enums and pointers of the same size are accepted for each other, and
so are pointers to signed and unsigned integers of the same size. ``void *`` and
byte pointers match any pointer.

Not checked
^^^^^^^^^^^

* calls where the format string is not a string literal
* whether a string given to ``%s`` is null terminated, which is the job of the
  `C String Checker`_
* the rest of a call, starting with a ``%U`` whose function is not named
  directly, has no body in the translation unit, passes its ``va_list`` on to
  another function, or has one of the errors above

Unformat Checker
----------------

The unformat checker looks at unformat functions, which are all functions of the
form ``uword unformat_xxx (unformat_input_t *input, va_list *args)``, and at
calls of ``unformat ()`` and ``unformat_user ()``. A mismatch here is worse
than in ``format ()``, as it can corrupt memory.

Unformat functions
^^^^^^^^^^^^^^^^^^

An unformat function has to read the same arguments on every path which does not
fail. A path which returns the constant 0 is a failure, and may leave arguments
unread.

``<function> succeeds before reading all of its arguments``

.. code-block:: c

   u32 *id;
   int flag = va_arg (*args, int);

   if (flag)
     return 1; /* id is not read */

   id = va_arg (*args, u32 *);

``<function> reads an argument only on some paths``

.. code-block:: c

   int flag = va_arg (*args, int);

   if (flag)
     {
       u32 *id = va_arg (*args, u32 *);
       return unformat (input, "%u", id);
     }

Conversions
^^^^^^^^^^^

Arguments of ``unformat ()`` have to match its format string. Here ``port`` is
``u16``, ``x`` is ``u32``, ``big`` is ``u64``, ``name`` is ``u8 *`` and ``f``
is ``f32``:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Call
     - Error
   * - ``unformat (i, "port %u", &port)``
     - ``%u writes 4 bytes, argument points to 2 byte u16``
   * - ``unformat (i, "x %u", &big)``
     - ``%u writes 4 bytes, argument points to 8 byte u64``
   * - ``unformat (i, "x %u", x)``
     - ``%u argument is not a pointer``
   * - ``unformat (i, "name %s", name)``
     - ``%s needs a pointer to a vector, argument points to u8``
   * - ``unformat (i, "f %f", &f)``
     - ``%f writes f64, argument points to f32``
   * - ``unformat (i, "%X", 8, &x)``
     - ``%X writes 8 bytes, argument points to 4 byte u32``
   * - ``unformat (i, "%u %u", &x)``
     - ``more conversions than arguments``
   * - ``unformat (i, "%u", &x, &x)``
     - ``more arguments than conversions``

Without a length modifier an integer conversion writes an ``int``. Use ``%wu``
for ``uword``, ``%lu`` for ``long`` and ``%llu`` for ``long long``. Smaller and
larger integers need a variable of one of these types, which is then assigned.

Arguments of %U
^^^^^^^^^^^^^^^

Arguments which follow ``%U``, or the function passed to ``unformat_user ()``,
have to match what the function reads:

.. code-block:: c

   uword
   unformat_foo (unformat_input_t *input, va_list *args)
   {
     u32 *id = va_arg (*args, u32 *);

     return unformat (input, "%u", id);
   }

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Call
     - Error
   * - ``unformat (i, "%U")``
     - ``%U without a function argument``
   * - ``unformat (i, "%U", unformat_foo)``
     - ``unformat_foo reads 1 arguments, only 0 passed``
   * - ``unformat (i, "%U", unformat_foo, &port)``
     - ``unformat_foo reads argument 1 as u32 *, u16 * is passed``

Types are matched as in the format checker, except that byte pointers don't
match any pointer. A function which reads a byte pointer may be given a pointer
to bytes, to a structure or to an array of bytes.

Not checked
^^^^^^^^^^^

* calls where the format string is not a string literal
* what ``%X`` and ``%D`` write, when their size argument is not a constant
* arguments which point to ``void`` or to an incomplete type
* the rest of a call, starting with a ``%U`` whose function is not named
  directly, has no body in the translation unit, passes its ``va_list`` on to
  another function, or has one of the errors above

Vector Checker
--------------

Vector macros accept any pointer.

``<operation>: element sizes differ, <type> has size <n>, <type> has size <n>``

The two vectors given to ``vec_append ()``, ``vec_prepend ()`` or
``vec_is_equal ()`` have elements of different sizes. Adding one such vector to
the other corrupts memory, and comparing them is always false.

.. code-block:: c

   u8 *s = 0;
   u32 *v = 0;

   vec_append (s, v);

``<operation>: argument is <what>, not a vector``

An array, a string literal or the address of a variable has no vector header, so
its length cannot be known and it cannot be resized or freed.

.. code-block:: c

   u32 a[4];

   vec_foreach (e, a) /* use ARRAY_LEN () instead */
     sum += e[0];

Not checked
^^^^^^^^^^^

* vectors with elements of the same size but of different types
* pointers which point into an array, for example a function parameter

Hash Checker
------------

``key points to local variable <name>, the hash keeps the pointer``

``hash_set_mem ()`` and ``hash_set1_mem ()`` store the pointer to the key and
not the key, which dangles when the function returns. Allocate the key, for
example with ``hash_set_mem_alloc ()``.

.. code-block:: c

   u32 key = port;

   hash_set_mem (m->index_by_port, &key, index);

The error is also given when the key is already in the hash, which keeps its
old pointer then.

Not checked
^^^^^^^^^^^

* hashes held in a local variable, which may be freed together with their keys
* keys reached through a local pointer variable

Foreach Checker
---------------

``<operation> changes <container> inside <loop> over it``

Adding elements to a vector or a pool may move it, which leaves the element
pointer of the loop dangling. Removing elements makes the loop skip some. A
change which is followed by ``break``, ``return`` or ``goto`` is accepted.

.. code-block:: c

   vec_foreach_index (i, v)
     if (v[i] == value)
       vec_del1 (v, i); /* the element moved to i is skipped */

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Loop
     - Reported changes
   * - ``vec_foreach``, ``vec_foreach_pointer``
     - adding and removing elements, freeing
   * - ``vec_foreach_index``
     - removing elements, freeing
   * - ``vec_foreach_backwards``
     - adding elements, freeing
   * - ``pool_foreach``, ``pool_foreach_pointer``
     - ``pool_get``, ``pool_alloc``, freeing

Not checked
^^^^^^^^^^^

* changes made by functions called from the loop
* ``pool_put ()``, and loops over pool indices

Hash loops
^^^^^^^^^^

Changing a hash inside ``hash_foreach ()``, ``hash_foreach_mem ()`` or
``hash_foreach_pair ()`` over it may reorganize it under the loop. Adding or
removing a key and freeing the hash are reported, but setting a new value for
the current key is accepted. Collect the keys and change the hash after the
loop:

.. code-block:: c

   hash_foreach (key, value, h, ({
     if (value == 0)
       hash_unset (h, key); /* use vec_add1 (keys, key) */
   }));

``break`` leaves ``hash_foreach_pair ()``, but not the other two loops.

Stale Pointer Checker
---------------------

``<pointer> is used after <operation> on line <n> may have moved <container>``

Adding elements to a vector or a pool may move it, and every pointer to one of
its elements dangles then. Keep the index and get the pointer again.

.. code-block:: c

   s = pool_elt_at_index (m->sessions, index);
   pool_get (m->sessions, child);
   child->parent = s->index; /* s may point to freed memory */

Each function is checked on its own. The pointers followed are local variables
set by ``pool_elt_at_index ()``, ``vec_elt_at_index ()``, ``pool_get ()`` or
``vec_add2 ()``, and their copies. The error is given if any path through the
function adds to the container, or frees it, before the pointer is read.

The container may in fact stay where it is, for example when it has a free
element or enough room left.

Not checked
^^^^^^^^^^^

* pointers returned by other functions, such as ``session_get ()``
* pointers stored in structures
* changes made by functions called in between
* containers returned by a function

Error Checker
-------------

``clib_error_t returned by <function> is ignored``

The caller of a function which returns ``clib_error_t *`` has to report or
free the error. Dropping it loses the error and leaks its memory.

.. code-block:: c

   clib_socket_init (&s); /* check the error */

A call cast to ``void`` is accepted.

Not checked
^^^^^^^^^^^

* functions whose body is in the translation unit and only returns null
* ``serialize ()`` and ``unserialize ()`` in functions which take a
  ``serialize_main_t *``, their errors jump to the outermost call

Pool Checker
------------

A pool is a vector with additional state, which most vector macros ignore. A
variable or a structure member is a pool if the same translation unit uses it
with ``pool_get ()``, ``pool_put ()``, ``pool_alloc ()`` or ``pool_free ()``.

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Error
     - Use instead
   * - ``vec_foreach over a pool also visits its free elements``
     - ``pool_foreach ()``
   * - ``vec_free on a pool leaks the pool state, use pool_free``
     - ``pool_free ()``
   * - ``vec_add1 on a pool bypasses the free list, use pool_get``
     - ``pool_get ()``
   * - ``vec_del1 on a pool moves pool elements``
     - ``pool_put ()``

The loop error is given for all vector loops, unless the loop body calls
``pool_is_free ()`` or ``pool_is_free_index ()``. It is also given for pools
which never release elements.

Not checked
^^^^^^^^^^^

* pools which the translation unit only reads
* pools accessed through a local copy of the pointer

C String Checker
----------------

``%s argument <name> may have no terminating zero, it is made by <function> ()
on line <n>``

``format ()`` and the ``%v`` conversion of ``unformat ()`` make vectors without
a terminating zero, and ``%s`` reads past their end. Print such a vector with
``%v``, or terminate it with ``vec_terminate_c_string ()``.

.. code-block:: c

   u8 *name = format (0, "node-%u", index);

   vlib_cli_output (vm, "%s", name); /* use %v */

Each function is checked on its own. The vectors followed are local variables
set by ``format ()``, ``va_format ()`` or ``%v`` of ``unformat ()``, and their
copies. The error is given if any path to the conversion leaves the vector
without the zero, which ``vec_add1 (name, 0)``,
``vec_terminate_c_string ()`` and a final ``%c`` with 0 add. A conversion with
a precision, such as ``%.*s``, limits how much is read and is accepted.

Not checked
^^^^^^^^^^^

* vectors stored in structures or returned by other functions
* C library functions which take a string, such as ``strlen ()``

Leak Checker
------------

``<variable> is not freed on this path, it is allocated by <operation> () on
line <n>``

``<variable> is not freed before it gets a new value, it is allocated by
<operation> () on line <n>``

Memory which only a local variable holds has to be freed on every path before
the function returns, and before the variable gets another value.

.. code-block:: c

   if (!unformat_user (input, unformat_line_input, line_input))
     return 0;

   if (!unformat (line_input, "index %u", &index))
     return clib_error_return (0, "bad input"); /* line_input is not freed */

   unformat_free (line_input);

Each function is checked on its own. The variables followed hold vectors, pools,
hashes, bitmaps or unformat inputs, allocated for example by ``vec_add1 ()``,
``pool_get ()``, ``format ()``, ``unformat ()``, ``hash_create ()`` or
``unformat_line_input``. A variable is no longer followed once its memory is
freed or handed over: returned, stored, or passed to a function which isn't
known to only read it.

Memory which any path returns or stores outside of the function, for example in
a structure member or a global variable, is never reported, also when another
path loses it.
A pointer into the memory counts too: returning or storing ``&p->member`` or
``p->array`` is the same as doing it with ``p``, and so is ``p + n`` or
``&p[n]``. A pointer to a member which is kept in a local variable follows
the same rule.

Paths are kept apart by what they hold and by local flags which are set to 0 or
1, so that memory which is allocated and freed under the same flag is accepted.
A pointer to allocated memory is taken to be not null. Other conditions are not
related to each other, and functions with very many paths are followed less
exactly.

Not checked
^^^^^^^^^^^

* memory held by structure members and global variables
* memory which some path returns or stores outside of the function
* memory passed to a function, also when the function doesn't free it, unless
  the function is annotated with ``__clib_borrows``
* memory owned by the elements of a freed vector or pool

Union Init Checker
------------------

``initializes member <member>, which <larger member> extends, the other <n>
bytes of <larger member> are undefined``

An initializer which names a member of a union sets only the bytes of that
member, the other bytes of the union are unspecified. In a local variable they
are stack garbage, which code reading a larger member then sees. A larger
member extends the smaller one when it starts with the same fields, with the
same names and types. Here ``sep_ext`` extends ``sep``, and its extended
configuration stays uninitialized:

.. code-block:: c

   vnet_listen_args_t a = {
     .sep = sep,
     .app_index = app_index,
   };

Initialize the largest member, then assign the smaller one:

.. code-block:: c

   vnet_listen_args_t a = {
     .sep_ext = SESSION_ENDPOINT_CFG_NULL,
     .app_index = app_index,
   };

   a.sep = sep;

Not checked
^^^^^^^^^^^

* static and global variables, whose other bytes are zero
* members which no other member extends, such as the alternatives of a tagged
  union, of which code reads only the one which was set

Annotations
-----------

A check which sees a call of a function defined in another file doesn't know
what it does. The leak checker takes it to keep or free the memory it is given,
and the error checker takes it to return errors. The function declaration in
the header can say more, with annotations defined in ``vppinfra/clib.h``. They
expand to nothing when the plugin is not used.

``__clib_returns_owned``
  The caller has to free what the function returns. The leak checker follows
  the variable which gets the result like memory from ``format ()``.

  .. code-block:: c

     __clib_returns_owned u8 *vl_api_from_api_to_new_vec (void *mp,
                                                          vl_api_string_t *astr);

``__clib_borrows``
  The function neither frees nor keeps the memory which is passed to it. The
  leak checker still follows a variable passed to it.

  .. code-block:: c

     __clib_borrows int vl_api_vec_to_api_string (const u8 *vec,
                                                  vl_api_string_t *str);

``__clib_format_fn (<n>)``
  The function takes a format string like ``format ()``, as argument number
  ``<n>`` counted from 1, and the arguments which follow it are checked by the
  format checker. This is how ``format ()``, ``vlib_cli_output ()`` and
  ``vlib_log ()`` are known, and how a wrapper which passes its format string
  to ``va_format ()`` is checked in every file which calls it. The leak
  checker still follows a variable passed as the format string or one of the
  arguments after it, as formatting only copies them.

  .. code-block:: c

     void errmsg (char *fmt, ...) __clib_format_fn (1);

``__clib_unformat_fn (<n>)``
  The same for a string which is read like the one of ``unformat ()``, with
  the pointers to write to after it, checked by the unformat checker.

  .. code-block:: c

     __clib_borrows clib_error_t *clib_sysfs_read (char *file_name, char *fmt, ...)
       __clib_unformat_fn (2);

``__clib_va_args ("<type>, <type>, ...")``
  The types which a format or unformat function reads with ``va_arg ()``, in
  order. Without it a ``%U`` which names a function defined in another file is
  not checked. The types are C type names such as ``u32``, ``uword *``,
  ``void *`` or ``ip4_address_t *``, found in the file which uses the function.
  A call is not checked in a file which doesn't know a type. The file which
  defines the function is checked against the annotation, and reports a
  function which reads other arguments than the annotation lists.

  .. code-block:: c

     format_function_t format_vnet_sw_if_index_name
       __clib_va_args ("vnet_main_t *, u32");

``__clib_vec_uses``, ``__clib_vec_grows``, ...
  What a vector, pool, hash or bitmap function of vppinfra does with its first
  argument, which is a vector. All the checks of vectors, pools, hashes and
  leaks know these functions from these annotations, and a function may have
  more than one of them:

  * ``__clib_vec_uses``: reads or changes it in place, and neither frees nor
    keeps it
  * ``__clib_vec_grows``: may add elements and move it
  * ``__clib_vec_shrinks``: may remove elements
  * ``__clib_vec_moves``: elements may get another index
  * ``__clib_vec_frees``: frees it
  * ``__clib_vec_resized``: returns it, possibly moved, and a new one when it
    is null
  * ``__clib_vec_pair``: the second argument is a vector with elements of the
    same size

  Functions which are only used on pools have ``__clib_pool_uses``,
  ``__clib_pool_grows`` and ``__clib_pool_frees`` instead, which tell the pool
  checker that their argument is a pool.

  .. code-block:: c

     __clib_pool_grows static_always_inline void
     _pool_get (void **pp, void **ep, uword align, int zero, uword elt_sz)

The annotation is put on the declaration in the header, so that it is seen by
every file which includes it.
