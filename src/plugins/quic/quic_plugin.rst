.. _quic_plugin:
.. _quicly: https://github.com/h2o/quicly

.. toctree::

QUIC HostStack
==============

The quic plugin provides an
`IETF QUIC protocol <https://tools.ietf.org/html/draft-ietf-quic-transport-22>`_ implementation.
It is designed with a modular architecture that separates the core QUIC functionality
from specific QUIC engine implementations.

This plugin adds the QUIC protocol to VPP's Host Stack. As a result QUIC is
usable both in internal VPP applications and in external apps.

**Maturity**

- This plugin is under current development: it should mostly work, but has not been thoroughly tested and should not be used in production.
- Only bidirectional streams are supported currently.

Architecture
^^^^^^^^^^^^

The QUIC plugin is split into two main components:

1. Core QUIC Plugin
   - Provides the framework and common functionality for QUIC protocol support
   - Manages QUIC contexts, sessions, and connections
   - Handles UDP transport layer integration
   - Provides a virtual function table interface for engine implementations

2. QUIC Engine Implementations

   - Implemented as separate plugins (e.g., quic_quicly, quic_openssl)
   - Each engine plugin provides a specific QUIC implementation
   - Engines register themselves with the core plugin through a virtual function table
   - Currently supported engines:

     - QUICLY engine (quic_quicly plugin)
     - OpenSSL engine (quic_openssl plugin)

Engine Interface
^^^^^^^^^^^^^^^^

The core QUIC plugin defines a virtual function table interface that each engine implementation must provide. This interface includes functions for:

- Engine initialization
- Connection management
- Stream handling
- Packet processing
- Crypto operations
- Statistics and debugging

Engine implementations register themselves with the core plugin using the registration functions:

.. code-block:: c

   void quic_register_engine (const quic_engine_vft_t *vft,
                            quic_engine_type_t engine_type);

Configuration
^^^^^^^^^^^^^

The QUIC plugin can be configured through VPP's configuration system. Key configuration options include:

- Default crypto engine selection
- Maximum packets per key
- Default congestion control algorithm
- Initial congestion window and Jumpstart for the quicly engine
- UDP FIFO size and preallocation
- Connection timeout settings

Set ``initial-cwnd-packets`` inside the ``quic`` startup block to configure
the initial congestion window for clients and servers. A value of zero uses
quicly's default of 10 packets. Use ``set quic initial-cwnd-packets <packets>``
to change the setting at runtime for new connections, including connections
accepted by existing listeners.

Set ``jumpstart-cwnd-packets`` in the same block to configure the Jumpstart
target for connections without prior delivery-rate information. Jumpstart is
disabled by default (zero). Jumpstart requires transmit pacing and quicly only
uses it when the target would let the connection send more in one RTT.

Both settings accept up to 128 packets. This leaves room in quicly's two-byte
packet-number encoding for smaller packets, acknowledgments, and skipped
packet numbers. Quicly uses a minimum of two packets for a nonzero setting.

``show quic`` displays the configured packet counts. ``show session verbose 2``
displays ``cwnd-init``, ``cwnd-max``, and ``jumpstart-cwnd`` in bytes for each
connection. ``cwnd-max`` includes the adopted Jumpstart window. A
``jumpstart-cwnd`` of zero means the connection has not used Jumpstart.

Usage
^^^^^

To use the QUIC plugin:

1. Enable the core QUIC plugin and desired engine plugin(s) in VPP's plugin configuration
2. Configure the plugin settings as needed
3. Use the QUIC API to create and manage QUIC connections and streams

Example configuration:

.. code-block:: shell

   # Enable QUIC plugins
   plugins {
       plugin quic_plugin.so { enable }
       plugin quic_quicly_plugin.so { enable }
   }

   # Configure QUIC settings
   quic {
       default-crypto-engine quicly
       max-packets-per-key 16777216
       default-quic-cc cubic
       udp-fifo-size 65536
       connection-timeout 30
   }

QUIC telemetry
^^^^^^^^^^^^^^

Start with ``show quic stats`` for totals of setup failures, receive rejects,
local failures, traffic, backpressure, path and peer events, and lifecycle
events. Use ``show quic stats thread <id>`` to display one VPP thread's
counters beside the totals. Thread 0 is the main thread.
It snapshots the worker counters under the worker barrier without walking
connection or timer pools. Counters survive the teardown of individual
connections and streams. ``clear quic stats`` resets cumulative counts on all
threads. QUIC counters are managed independently of ``show errors`` and
``clear errors``.

RX UDP counters include complete datagrams presented for QUIC processing,
including datagrams subsequently rejected. TX UDP counters include datagrams
enqueued to UDP session FIFOs. Both byte counts measure UDP payload. The RX
decoded QUIC packet counter measures routed packets after decoding. A UDP
datagram can contain multiple QUIC packets.

Quicly reports packets sent, packets marked lost, and probe timeouts (PTOs).
The acknowledged packet count includes late acknowledgments, which also have
their own counter. Peer connection closes count Quicly notifications. A
received stateless reset counts when it puts the connection into draining. An
outgoing stateless reset counts once its UDP datagram is enqueued. After a
clear, existing connections contribute only new events.

Handshake failures are counted once per failed attempt. The timeout rows count
timeouts reported by the QUIC engine. A handshake that ends without a specific
cause reported by the engine is counted under other failures. The accept
timeout counts expiration before a QUIC connection was created. A receive
reject and a later accept timeout can both occur on the same UDP session.

The stream event counters distinguish locally opened streams from peer-opened
streams. The stream FIFO setup counter covers peer-opened streams. Engine
connection acceptance can precede handshake completion and application
handoff. The connection closed counter advances after ``quicly_free``
completes.

Live engine connection and stream totals are preserved by ``clear quic stats``.
An object can be created on one worker and freed on another, so the CLI sums
signed lifecycle deltas across threads. These totals include objects in transit
during migration. Compare them with a pre-test baseline after allowing closing
and draining to finish.

Cleanup diagnostics
^^^^^^^^^^^^^^^^^^^

``show quic`` reports the allocated VPP context count per thread as
``ctx pool used/slots``. With the quicly engine, it also reports independent
live object counts:

* ``quicly connections`` counts connection objects through quicly's
  ``update_open_count`` callback, including handshakes and closing connections.
* ``quicly streams`` counts application streams through their open and destroy
  callbacks. Internal crypto streams are excluded.

``show quic verbose`` additionally walks the context pools and reports each
thread's connection, stream, listener, and reserved context counts. Connection
contexts are grouped by their raw ``conn_state``, including contexts without an
engine connection. States with zero contexts are omitted. The reserved entry
at index zero is excluded from the type and state counts.

Each thread also shows ``active timers: ACCEPT N TX N``, counted directly from
its timer-wheel pool, excluding permanent list heads. These counts include
scheduled timers even if their owning context has been released. A live
connection can have no TX timer while immediate work is queued as a session
event.

``show session verbose 2`` shows a line such as
``timers: ACCEPT inactive TX active`` for individual QUIC connections.
Half-open connections show only ``timers: TX active/inactive``. This status is
read directly from the context's timer handles without walking the timer pool.
Streams and listeners do not show this line.

``show quic crypto context`` lists the shared TLS contexts.

The context and timer pool walks and the round trip time and traffic statistics
collected from live connections run only with ``verbose``. Plain ``show quic``
reads pool usage and counters without walking either pool.

Getting started
^^^^^^^^^^^^^^^

* A common sample setup is with two vpp instances interconnected #twovppinstances
* Ensure your vpp configuration file contains ``session { evt_qs_memfd_seg }``
* Then run ``session enable`` in the debug cli (vppctl)

This plugin can be tested in the following cases.

Internal client
^^^^^^^^^^^^^^^

This application is a simple command to be run on the debug cli to test connectivity & throughput on QUIC over the debug cli (vppctl). It does not reflect reality and is mostly used for internal tests.

* Run ``vperf server uri quic://1.1.1.1/1234`` on your first instance
* Then ``vperf client uri quic://20.20.1.1/1`` on the second one

Source for the internal client lives in ``src/plugins/vperf/builtin/vperf_client.c``

External client
^^^^^^^^^^^^^^^

This setup reflects the use case of an app developer using vpp to create a quic client / server. The application is an external binary that connects to VPP via its binary API.

After having setup two interconnected vpps, you can attach the quic_echo binary to each of them.

* The binary can be found in ``./build-root/build-vpp[_debug]-native/vpp/bin/quic_echo``
* To run the client & server use ``quic_echo socket-name /vpp.sock client|server uri quic://1.1.1.1/1234``
* Several options are available to customize the amount of data sent, number of threads, logging and timing.

The behavior of this app when run with ``nclient 2/4`` is two first establish 2 connections with the given peer, and once everything has been opened start opening 4 quic streams, and transmit data. Flow is as follows.

.. image:: /_images/quic_plugin_echo_flow.png

This allows timing of either the whole setup & teardown or specific phases in assessing the protocol's performance

Source for the internal client lives in ``src/plugins/hs_apps/sapi/quic_echo.c``

VCL client
^^^^^^^^^^

The hoststack exposes a simplified API call the VCL (blocking posix like calls), this API is used by a sample client & server implementation that supports QUIC, TCP and UDP.

* The binaries can be found in ``./build-root/build-vpp[_debug]-native/vpp/bin/``
* Create the VCL conf files ``echo "vcl { api-socket-name /vpp.sock }" | tee /tmp/vcl.conf]``
* For the server ``VCL_CONFIG=/tmp/vcl.conf ; vperf_server -p QUIC 1234"``
* For the client ``VCL_CONFIG=/tmp/vcl.conf ; vperf_client -p QUIC 1.1.1.1 1234"``

Source for the internal client lives in ``src/plugins/vperf/vcl/vperf_client.c``

A basic usage is the following client side

.. code-block:: C

  #include <vcl/vppcom.h>
  int fd = vppcom_session_create (VPPCOM_PROTO_QUIC);
  vppcom_session_tls_add_cert (/* args */);
  vppcom_session_tls_add_key (/* args */);
  vppcom_session_connect (fd, "quic://1.1.1.1/1234"); /* create a quic connection */
  int sfd = vppcom_session_create (VPPCOM_PROTO_QUIC);
  vppcom_session_stream_connect (sfd, fd); /* open a quic stream on the connection*/
  vppcom_session_write (sfd, buf, n);

Server side

.. code-block:: C

  #include <vcl/vppcom.h>
  int lfd = vppcom_session_create (VPPCOM_PROTO_QUIC);
  vppcom_session_tls_add_cert (/* args */);
  vppcom_session_tls_add_key (/* args */);
  vppcom_session_bind (fd, "quic://1.1.1.1/1234");
  vppcom_session_listen (fd);
  int fd = vppcom_session_accept (lfd); /* accept quic connection*/
  vppcom_session_is_connectable_listener (fd); /* is true */
  int sfd = vppcom_session_accept (fd); /* accept quic stream */
  vppcom_session_is_connectable_listener (sfd); /* is false */
  vppcom_session_read (sfd, buf, n);


Internal Mechanics
------------------

QUIC constructs are exposed as follows:

- QUIC connections and streams are both regular host stack session, exposed via the API with their 64bits handle.
- QUIC connections can be created and destroyed with regular ``connect`` and ``close`` calls with ``TRANSPORT_PROTO_QUIC``.
- Streams can be opened in a connection by calling ``connect`` again and passing the handle of the connection to which the new stream should belong.
- Streams can be closed with a regular ``close`` call.
- Streams opened by peers can be accepted from the sessions corresponding to QUIC connections.
- Data can ba exchanged by using the regular ``send`` and ``recv`` calls on the stream sessions.

Data structures
^^^^^^^^^^^^^^^

Quic relies on the hoststack constructs, namely applications, sessions, transport_connections, and app_listeners. When listening on a port with the quic protocol, an external application :

* Attaches to vpp and register an ``application``
* It creates an ``app_listener`` and a ``quic_listen_session``.
* The ``quic_listen_session`` relies on a ``transport_connection`` (``lctx``) to access the underlying ``udp_listen_session`` that will receive packets.
* Upon connection request, we create the same data structure (``quic_session``, ``qctx``, ``udp_session``) and pass a handle to the ``quic_session`` in the accept callback to acknowledge the creation of a quic connection. All further UDP datagrams for the peers at each end of the connection will be exchanged through the ``udp_session``
* Upon receiving a Stream opening request, we create the ``stream_session`` and its transport ``sctx`` and pass the handle to the ``stream_session`` back to the app. Here we don't have any UDP datastructures, as all datagrams are bound to the connection.


Those structures are linked as follows :

.. image:: /_images/quic_plugin_datastructures.png

Debugging
^^^^^^^^^

The QUIC plugin provides several debugging features:

- Log levels for different types of events (errors, connection/stream events, packet events, timer events)
- Connection and stream statistics
- Debug macros for development
