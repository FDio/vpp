.. _crypto_devel:

=====================
Crypto infrastructure
=====================

Overview
========

The crypto infrastructure in ``src/vnet/crypto`` separates the code which needs
cryptographic operations (a *consumer*, such as IPsec) from the code which
implements them (an *engine*). Configuration and operation of the engines is
described in :ref:`crypto_user`.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - File
     - Contents
   * - ``crypto.h``
     - Algorithms, contexts, operations and the asynchronous interface.
   * - ``hash.h``
     - Hash interface, included by ``crypto.h``.
   * - ``engine.h``
     - Registration of synchronous engines.
   * - ``crypto.c``
     - Engine loading and selection, synchronous processing.
   * - ``context.c``
     - Contexts and key handling.
   * - ``node.c``
     - The ``crypto-enq`` and ``crypto-async`` nodes.

Concepts
========

algorithm (``vnet_crypto_alg_t``)
   A cipher, an AEAD, an HMAC or a combination of a cipher and an HMAC. Some
   algorithms also exist with a fixed ICV length, or with fixed ICV and AAD
   lengths, which are then part of the name (``..._ICV16``,
   ``..._ICV16_AAD8``). The algorithms are defined by the ``foreach_crypto_*``
   macros in ``crypto.h``; ``show crypto algorithm`` lists them on a running
   VPP.

hash algorithm (``vnet_crypto_hash_alg_t``)
   A plain hash. These form a separate set with their own contexts and
   operations. Note that ``VNET_CRYPTO_ALG_SHA2_256`` is HMAC-SHA-256, while
   ``VNET_CRYPTO_HASH_ALG_SHA2_256`` is SHA-256.

operation type (``vnet_crypto_op_type_t``)
   ``ENCRYPT``, ``DECRYPT`` or ``HMAC``.

handler type (``vnet_crypto_handler_type_t``)
   ``SIMPLE`` (synchronous, contiguous data), ``CHAINED`` (synchronous,
   scattered data) or ``ASYNC``.

engine
   A named set of handlers with a priority. For each algorithm, operation type
   and handler type one engine is active: normally the one with the highest
   priority, unless the user selected another.

context (``vnet_crypto_ctx_t``)
   The keys of one algorithm together with the data which engines derived from
   them, such as expanded keys or hardware sessions. Every request refers to a
   context.

Contexts
========

A consumer creates a context for each key and keeps it as long as the key is in
use:

.. code-block:: c

   vnet_crypto_ctx_t *ctx;

   ctx = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_128_CBC_SHA2_256_ICV16);

   if (!vnet_crypto_ctx_set_cipher_key (ctx, cipher_key, cipher_key_len) ||
       !vnet_crypto_ctx_set_auth_key (ctx, auth_key, auth_key_len))
     {
       vnet_crypto_ctx_destroy (vm, ctx);
       return VNET_API_ERROR_KEY_LENGTH;
     }

* The key setting functions return 1 on success and 0 on failure.
* A cipher key must have the length required by the algorithm. HMAC keys may
  have any length. A length of 0 removes the key.
* Contexts can be created only after the engines are loaded, which happens when
  VPP enters the main loop, so not from a ``VLIB_INIT_FUNCTION``.
* Setting a key rebuilds the key data of the context in place. Worker threads
  must not use the context meanwhile, for example because the worker barrier is
  held.
* ``vnet_crypto_ctx_destroy`` does not free the context immediately, but at the
  next release of the worker barrier. It doesn't wait for asynchronous requests
  which are still in flight.

A new context uses the active engines. ``vnet_crypto_ctx_set_engine`` selects an
engine for one context and handler type;
``vnet_crypto_get_engine_index_by_name`` returns the engine id, or
``VNET_CRYPTO_ENGINE_ID_INVALID``. A later change of the active engine moves the
contexts which use the previously active one, also if it was selected for them
explicitly.

Synchronous operations
======================

The consumer fills an array of ``vnet_crypto_op_t``, one element per request,
and processes them together. ``vnet_crypto_op_init`` has to be called before
the other fields are set.

.. list-table::
   :header-rows: 1
   :widths: 30 20 50

   * - Algorithm kind
     - Operation type
     - Fields
   * - cipher
     - encrypt, decrypt
     - ``src``, ``dst``, ``len``, ``iv``
   * - AEAD
     - encrypt, decrypt
     - as cipher, and ``aad``, ``aad_len``, ``auth`` (the tag), ``auth_len``
   * - cipher and HMAC
     - encrypt, decrypt
     - as cipher, and ``auth_src``, ``auth_src_len``, ``auth`` (the digest),
       ``auth_len``
   * - HMAC
     - HMAC
     - ``auth_src``, ``auth_src_len``, ``auth``, ``auth_len``

Decryption with an AEAD, or with a cipher and HMAC algorithm, verifies ``auth``.
An HMAC operation writes the digest to ``auth``. With the
``VNET_CRYPTO_OP_FLAG_HMAC_CHECK`` flag it compares the computed digest with
``auth`` instead.

For example, with the context of an AEAD algorithm:

.. code-block:: c

   vnet_crypto_op_t ops[VLIB_FRAME_SIZE], *op = ops;
   u32 n_done;

   for (u32 i = 0; i < n_packets; i++, op++)
     {
       vnet_crypto_op_init (ctx, op);
       op->type = VNET_CRYPTO_OP_TYPE_ENCRYPT;
       op->src = op->dst = data[i];
       op->len = data_len[i];
       op->iv = iv[i];
       op->aad = aad[i];
       op->aad_len = 8;
       op->auth = tag[i];
       op->auth_len = 16;
       op->user_data = i;
     }

   n_done = vnet_crypto_process_ops (vm, ops, 0, n_packets);

``vnet_crypto_process_ops`` needs at least one operation. It passes operations
which share a handler to the engine in batches, sets the ``status`` of every
operation and returns the number of completed ones. If that is less than the
number of operations, the consumer finds the failed ones by their status, such
as ``VNET_CRYPTO_OP_STATUS_FAIL_BAD_HMAC`` or
``VNET_CRYPTO_OP_STATUS_FAIL_NO_HANDLER``. ``user_data`` is for the consumer.

Chained data
------------

If the data is not contiguous, set ``VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS`` in
``flags``, describe the pieces with an array of ``vnet_crypto_op_chunk_t``
(``src``, ``dst``, ``len``) and pass that array to
``vnet_crypto_process_ops``:

* ``chunk_index`` and ``n_chunks`` replace ``src``, ``dst`` and ``len``,
* ``auth_chunk_index`` and ``auth_n_chunks`` replace ``auth_src`` and
  ``auth_src_len``.

``aad`` stays a pointer. Chained and contiguous operations can be mixed in one
array.

Hashing
=======

.. code-block:: c

   vnet_crypto_hash_ctx_t *ctx;
   vnet_crypto_hash_op_t op;

   ctx = vnet_crypto_hash_ctx_create (VNET_CRYPTO_HASH_ALG_SHA2_256);

   vnet_crypto_hash_op_init (&op);
   op.ctx = ctx;
   op.src = data;
   op.len = data_len;
   op.digest = digest;
   vnet_crypto_process_hash_ops (vm, &op, 0, 1);

   vnet_crypto_hash_ctx_destroy (ctx);

Chained data works as for other operations, with ``chunk_index`` and
``n_chunks``. Hashing is synchronous only. A hash context takes the active engine
when it is created and keeps it; ``vnet_crypto_hash_ctx_set_engine`` changes it.
``vnet_crypto_hash_ctx_destroy`` frees the context immediately.

Asynchronous operations
=======================

Asynchronous requests are encryption or decryption of data in packet buffers.
The consumer hands frames of buffers to the ``crypto-enq`` node and receives
them back in a node of its own:

.. code-block:: text

   consumer node --> crypto-enq --> engine enqueue node
                                           :
                     consumer post node <-- engine dequeue node

Every buffer handed to ``crypto-enq`` reaches the post node, whether the request
succeeded or not. Neither the crypto infrastructure nor the engines drop or free
buffers, so the consumer can always release what it holds for them. Buffers of
one frame may arrive at the post node in several frames.

Setup
-----

The post node receives buffer indices as the vector, contexts as auxiliary data
and ``vnet_crypto_frame_scalar_data_t`` as scalar data, and has to be registered
accordingly:

.. code-block:: c

   VLIB_REGISTER_NODE (my_post_node) = {
     .name = "my-post",
     .vector_size = sizeof (u32),
     .scalar_size = sizeof (vnet_crypto_frame_scalar_data_t),
     .aux_size = sizeof (vnet_crypto_ctx_t *),
     /* ... */
   };

At initialization the consumer registers it, and keeps the returned index:

.. code-block:: c

   my_main.post_next = vnet_crypto_register_post_node (vm, "my-post");

The node which submits requests needs ``crypto-enq`` as one of its next nodes.

Submitting
----------

Each buffer carries a ``vnet_crypto_buffer_metadata_t``, obtained with
``vnet_crypto_buffer_get_metadata``. It occupies ``vnet_buffer2 (b)->unused``,
which is therefore not available for other data. Offsets are relative to the
current data of the buffer at the time it is handed over. The data is processed
in place.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Field
     - Meaning
   * - ``cipher_data_start_off``, ``cipher_data_len``
     - Data to encrypt or decrypt.
   * - ``auth_data_start_off``, ``auth_data_len``
     - Data covered by the HMAC (cipher and HMAC algorithms).
   * - ``iv_off``
     - IV.
   * - ``aad_off``, ``aad_len``
     - Additional authenticated data (AEAD algorithms).
   * - ``icv_off``, ``icv_len``
     - Tag or digest.
   * - ``is_hmac_check``
     - Set to verify the digest on decryption with a cipher and HMAC
       algorithm.
   * - ``is_chained_buffers``
     - The buffer is the head of a chain.

The context of each buffer goes into an array of ``u64``, parallel to the buffer
indices. Contexts of different algorithms can be mixed, ``crypto-enq`` groups the
buffers by engine and algorithm.

.. code-block:: c

   vnet_crypto_enq_scalar_data_t scalar = {
     .next_node_index = my_main.post_next,
     .op_type = VNET_CRYPTO_OP_TYPE_ENCRYPT,
   };

   vnet_crypto_enqueue_to_crypto_enq (vm, node, bi, (u64 *) ctxs,
                                      MY_NEXT_CRYPTO_ENQ, n, &scalar);

Data which the consumer needs after completion has to be stored in the buffer.

Completion
----------

The scalar data of the frame says which buffers failed. The ``status`` field of
the buffer metadata is valid only in frames with failures:

.. code-block:: c

   vnet_crypto_frame_scalar_data_t *sd = vlib_frame_scalar_args (frame);
   uword i;

   if (vnet_crypto_frame_n_failures (sd))
     foreach_vlib_frame_bitmap_set_bit_index (i, sd->failed_bitmap)
       {
         vnet_crypto_op_status_t status;

         status = vnet_crypto_buffer_get_metadata (b[i])->status;
         /* drop or otherwise handle buffer i */
       }

``src/vnet/ipsec/esp_encrypt.c`` and ``src/vnet/ipsec/esp_decrypt.c`` are
examples of both the synchronous and the asynchronous interface.

Writing a synchronous engine
============================

An engine is a shared object, normally built from a directory under
``src/crypto_engines`` with:

.. code-block:: cmake

   add_vpp_crypto_engine(myengine SOURCES main.c)

VPP loads the objects found in the ``vpp_crypto_engines`` library directory when
it enters the main loop. The engine describes itself with static registrations:

.. code-block:: c

   #include <vnet/crypto/crypto.h>
   #include <vnet/crypto/engine.h>

   VNET_CRYPTO_REGISTER_ENGINE () = {
     .name = "myengine",
     .desc = "My Crypto Engine",
     .prio = 60,
     .init_fn = my_engine_init, /* returns an error string, or 0 */
   };

   VNET_CRYPTO_REGISTER_ALG_GROUP (my_gcm128_group) = {
     .probe_fn = my_probe,
     .max_key_data_sz = sizeof (my_key_data_t),
     .key_change_fn = my_gcm128_key_change,
   };

   VNET_CRYPTO_REGISTER_ALG (my_gcm128) = {
     .group = &my_gcm128_group,
     .alg_id = VNET_CRYPTO_ALG_AES_128_GCM,
     .simple = { .enc_fn = my_enc, .dec_fn = my_dec },
     .chained = { .enc_fn = my_enc_chained, .dec_fn = my_dec_chained },
   };

HMAC algorithms set ``hmac_fn`` instead of ``enc_fn`` and ``dec_fn``. Handlers
which the engine does not provide are left empty.

Algorithm groups
----------------

A group has the key handling and the CPU requirements of a set of algorithms.
``probe_fn`` returns a value of 0 or less if the group can't be used on this
system, otherwise higher values are preferred. A group without ``probe_fn`` has
priority 1.

Groups with the same name are variants of each other, and only the one with the
highest probe result is registered. The macro uses the variable name unless
``name`` is set, so compiling one source file several times with different
instruction set flags produces the variants, as the ``native`` engine does.

Handlers
--------

.. code-block:: c

   u32 handler (vnet_crypto_op_t *ops[], vnet_crypto_op_chunk_t *chunks,
                u32 n_ops, clib_thread_index_t thread_index);

A handler receives at most ``VLIB_FRAME_SIZE`` operations, sets the ``status`` of
every one of them and returns the number of completed ones.

Key data
--------

Each context reserves memory for every handler type, large enough for any of the
registered engines. The ``key_change_fn`` of a group is called when keys are
set, when a context moves to another engine and when it is destroyed:

.. code-block:: c

   static void
   my_gcm128_key_change (vnet_crypto_ctx_t *ctx,
                         vnet_crypto_key_change_args_t *args)
   {
     if (args->action != VNET_CRYPTO_KEY_DATA_ADD)
       return;

     my_expand_key (args->key_data, vnet_crypto_get_cipher_key (ctx));
   }

* The core zeroes the key data between removal and addition. An engine which
  allocated resources releases them on ``VNET_CRYPTO_KEY_DATA_REMOVE``.
* With ``key_data_per_thread`` set in the group, each thread has its own copy.
  The function is then called once for every thread, with the
  ``VNET_CRYPTO_THREAD_KEY_DATA_ADD`` and
  ``VNET_CRYPTO_THREAD_KEY_DATA_REMOVE`` actions.
* The function has to cope with incomplete keys. For a cipher and HMAC algorithm
  it is already called when only one of the two keys is set.
  ``ctx->cipher_key_sz`` and ``ctx->auth_key_sz`` tell what is present.

Handlers read the data with ``vnet_crypto_get_simple_key_data`` or
``vnet_crypto_get_chained_key_data`` according to their handler type, or with the
``_for_thread`` variants.

Hash algorithms
---------------

Hashes are registered with ``VNET_CRYPTO_REGISTER_HASH_ALG_GROUP`` and
``VNET_CRYPTO_REGISTER_HASH_ALG``, which sets ``alg_id``, ``simple_fn`` and
``chained_fn``. Groups are probed as above. There is no key data.

Writing an asynchronous engine
==============================

Hardware drivers should use the crypto device support of the
:ref:`dev_framework`, see :ref:`dev_crypto`. The rest of this section describes
the interface underneath. ``src/plugins/crypto_sw_scheduler`` is an example.

An asynchronous engine has one or more enqueue nodes and a dequeue node. All of
them are siblings of ``crypto-async``, which gives them the consumer post nodes
as next nodes. The enqueue nodes use the same frame layout as the post nodes.

Registration
------------

In an init function which runs after ``vnet_crypto_init``:

.. code-block:: c

   engine = vnet_crypto_register_engine (vm, "myasync", 100, "My Async Engine");
   vnet_crypto_register_engine_deq_node (vm, engine, my_deq_node.index);
   vnet_crypto_register_async_alg (vm, engine, VNET_CRYPTO_ALG_AES_128_GCM_ICV16_AAD8,
                                   VNET_CRYPTO_OP_TYPE_ENCRYPT, my_enq_node.index);

The dequeue node has to be registered before the algorithms.
``vnet_crypto_unregister_async_alg`` withdraws an algorithm.

An engine which derives data from the keys registers a key change function with
``vnet_crypto_register_key_change_handler``, one for all its algorithms, and
reads the data with ``vnet_crypto_get_async_key_data``. The layout of contexts is
fixed when VPP enters the main loop. By then, 16 bytes per thread are reserved
for asynchronous key data, or more if the registered engines need it. An engine
which registers later and needs a larger area reserves it beforehand with
``vnet_crypto_reserve_async_key_data``.

Enqueue node
------------

A frame passed to an enqueue node holds buffers of one algorithm and operation
type: buffer indices, contexts and ``vnet_crypto_frame_scalar_data_t``. An engine
which keeps the frame until the requests complete sets
``VLIB_NODE_FLAG_FRAME_NO_FREE_AFTER_DISPATCH`` on the node.

A frame which can't be accepted goes back to the consumer with the reason:

.. code-block:: c

   return vnet_crypto_frame_to_consumer (vm, node, frame,
                                         VNET_CRYPTO_OP_STATUS_FAIL_QUEUE_FULL);

Dequeue node
------------

The dequeue node, typically an input node in interrupt state, returns the
completed frames. If some elements failed, it records the status of every element
first:

.. code-block:: c

   if (n_failed)
     vnet_crypto_frame_set_statuses (vm, frame, statuses);

   vnet_crypto_frame_to_consumer (vm, node, frame,
                                  VNET_CRYPTO_OP_STATUS_COMPLETED);

Passing any other status to ``vnet_crypto_frame_to_consumer`` fails the whole
frame with it. Either way, every frame an engine receives has to reach the
consumer.

Testing
=======

The ``unittest`` plugin, which is disabled by default, tests the engines against
known vectors and measures their performance:

.. code-block:: console

   vpp# test crypto
   vpp# test crypto engine openssl
   vpp# test crypto async
   vpp# test crypto perf aes-128-gcm

The tests run from the source tree with ``make test TEST=test_crypto``.
