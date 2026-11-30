.. _crypto_user:

======
Crypto
======

VPP features which encrypt, decrypt or authenticate data, such as
:ref:`IPsec <ipsec>` and WireGuard, share one crypto layer. The layer hands the
work to **crypto engines**. This page describes how to see which engines are
available, how to choose between them and how to use asynchronous processing.

The programming interfaces are described in :ref:`crypto_devel`.

Engines
=======

A synchronous engine does the work on the CPU, on the thread which processes the
packet. An asynchronous engine takes requests and completes them later, in
hardware or on another thread.

.. list-table::
   :header-rows: 1
   :widths: 24 14 62

   * - Engine
     - Type
     - Description
   * - ``native``
     - synchronous
     - Part of VPP, optimized for the instruction set of x86_64 and Arm processors.
   * - ``ipsecmb``
     - synchronous
     - Intel IPsec Multi-Buffer library. Present if VPP was built with it.
   * - ``openssl``
     - synchronous
     - OpenSSL library.
   * - ``sw_scheduler``
     - asynchronous
     - ``crypto_sw_scheduler`` plugin. Spreads the work of synchronous engines
       over threads.

Native drivers add asynchronous engines for hardware crypto devices, see the
list of crypto drivers in :ref:`drivers`.

Which engines are present depends on the build, the CPU, the enabled plugins and
the attached devices. Engines don't support the same set of algorithms.

Showing what is available
=========================

The following commands describe the running VPP:

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Command
     - Shows
   * - ``show crypto engines``
     - The registered engines with their priority and description.
   * - ``show crypto algorithm``
     - The algorithms known to VPP.
   * - ``show crypto algorithm <name>``
     - Details of one algorithm.
   * - ``show crypto handlers``
     - For every algorithm and operation, the engines which implement it. ``*``
       marks the engine in use, ``+`` the asynchronous engine selected with
       ``set crypto handler``.
   * - ``show crypto async status``
     - For every asynchronous engine, the state of its dequeue node on each
       thread.

Choosing an engine
==================

The engine is chosen separately for each algorithm and for three kinds of
processing:

``simple``
   Synchronous, the data of a packet is contiguous.

``chained``
   Synchronous, the data of a packet is spread over a chain of buffers.

``async``
   Asynchronous.

By default the engine with the highest priority wins. Of two engines with the
same priority, the one which registered the algorithm last is used.

The choice can be changed at run time, and also applies to keys which already
exist, for example those of configured IPsec SAs:

.. code-block:: text

   set crypto handler <algorithm> [<algorithm> ...] <engine> [simple] [chained] [both] [async]
   set crypto handler all <engine> [simple] [chained] [both] [async]

``both`` stands for ``simple`` and ``chained``. Give at least one of the four
keywords, without them the command changes nothing. Use the algorithm names
which ``show crypto algorithm`` prints. For example:

.. code-block:: console

   vpp# set crypto handler aes-256-gcm-icv16-aad8 openssl both
   vpp# set crypto handler aes-256-gcm-icv16-aad8 sw_scheduler async

A selection of an asynchronous engine is remembered. If the engine does not
offer the algorithm at the moment, for example because its device is not
attached, it takes over when it does.

The binary API has the message ``crypto_set_handler``. It always selects
synchronous handlers, optionally together with the asynchronous one, so it can't
select an engine which is only asynchronous.

Disabling engines
=================

The ``crypto-engines`` section of the startup configuration controls which of
``native``, ``ipsecmb`` and ``openssl`` are loaded. To disable one engine:

.. code-block:: text

   crypto-engines {
     openssl { disable }
   }

To disable all of them except those listed:

.. code-block:: text

   crypto-engines {
     default { disable }
     native { enable }
   }

The section does not apply to the other engines. ``sw_scheduler`` is disabled by
disabling its plugin, and the engines of the native drivers exist only for
attached devices:

.. code-block:: text

   plugins {
     plugin crypto_sw_scheduler_plugin.so { disable }
   }

Asynchronous crypto
===================

Features use synchronous crypto unless they are told otherwise, and
asynchronous processing needs an asynchronous engine.

For IPsec it is enabled for all SAs with:

.. code-block:: console

   vpp# set ipsec async mode on

or for a single SA with the ``async`` keyword of ``ipsec sa add``. Note that
``set ipsec async mode off`` switches all SAs to synchronous processing,
including those added with ``async``.

For WireGuard:

.. code-block:: console

   vpp# set wireguard async mode on

Software scheduler
------------------

The ``sw_scheduler`` engine queues the requests of a thread, and any thread with
crypto processing enabled may execute them using the synchronous engines. The
results are returned to the thread which submitted them. This helps when a few
threads receive most of the traffic, for example that of a single large IPsec
SA.

When there are worker threads, all of them process requests and the main thread
does not. Processing can be turned off for a worker, but not for the last one:

.. code-block:: console

   vpp# set sw_scheduler worker 0 crypto off
   vpp# show sw_scheduler workers

Each thread has one queue for encryption and one for decryption. The size of a
queue, in frames, must be a power of two and defaults to 64:

.. code-block:: text

   crypto_sw_scheduler {
     crypto-sw-scheduler-queue-size 128
   }

Hardware engines
----------------

Crypto devices of the native drivers are attached in the ``devices`` section of
the startup configuration or with the ``device attach`` command. See the list of
crypto drivers in :ref:`drivers` and, for their common queue settings,
:ref:`dev_crypto`.

Troubleshooting
===============

Failed asynchronous requests are counted by the node which noticed the failure
and by the feature which submitted them. ``show errors`` lists the counters,
among them:

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Counter
     - Meaning
   * - ``no-handler``
     - No asynchronous engine implements the algorithm.
   * - ``queue-full``
     - The queue of the engine is full. For ``sw_scheduler``, use a larger queue
       or let more workers process requests.
   * - ``no-queue``
     - The thread has no queue on the crypto device.
   * - ``bad-hmac``
     - The integrity check of received data failed.

To see how the engines were loaded and which implementations were selected for
the CPU, raise the log level in the startup configuration and use
``show logging``:

.. code-block:: text

   logging {
     class crypto/main { level debug }
   }
