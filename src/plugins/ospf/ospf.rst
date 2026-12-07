.. _ospf_plugin:

OSPF
====

The ospf plugin implements OSPF version 2 (RFC 2328), the link state routing
protocol for IPv4. VPP exchanges routes with the other OSPF routers of its
networks and installs the ones it calculates in the FIB, with equal cost
multipath.

Each VRF has its own OSPF instance, with its own router-id, areas and routes.
The plugin supports:

* broadcast, point-to-point, NBMA and point-to-multipoint networks, and
  passive interfaces
* the designated router and the backup designated router
* several areas, VPP as an area border router, with address ranges, stub
  areas, NSSAs (RFC 3101) and virtual links
* VPP as an AS boundary router, describing configured networks and the
  connected and static routes of its FIB
* routes from the AS-external-LSAs of other routers, with type 1 and type 2
  metrics
* authentication with a simple password, or with HMAC-SHA keys (RFC 5709)
* opaque LSAs (RFC 5250), stored and flooded, VPP originates none
* helping neighbors which restart gracefully (RFC 3623)

Demand circuits, a graceful restart of VPP itself and traffic engineering are
not supported.

Getting started
---------------

OSPF starts in a VRF when it gets a router-id, and runs on the interfaces it
is enabled on. The interface takes the VRF of its IPv4 table, and OSPF uses
its first IPv4 address:

.. code-block:: console

   vpp# set interface ip address GigabitEthernet0/8/0 192.0.2.1/24
   vpp# set interface state GigabitEthernet0/8/0 up
   vpp# set ospf router-id 10.0.0.1
   vpp# set ospf interface GigabitEthernet0/8/0 area 0

``delete ospf`` stops the instance and removes its routes from the FIB, the
commands take ``vrf <table-id>`` for a VRF other than 0.

The routes OSPF installs have the ``ospf`` FIB source, routes from the API and
the CLI win over them.

Interfaces
----------

``set ospf interface <interface> area <area-id>`` enables OSPF on an
interface, or changes its parameters. The area id is written as a number or as
an IPv4 address. The other parameters are:

``network broadcast|point-to-point|non-broadcast|point-to-multipoint``
   Type of the network, point-to-point for point-to-point interfaces and
   broadcast for the others by default. On a point-to-point network there is
   no DR, and the neighbor is known by its router-id. A non-broadcast (NBMA)
   network elects a DR like a broadcast one, but sends no multicast, the
   neighbors are configured, see below. A point-to-multipoint network has no
   DR, VPP is adjacent to each neighbor, which it finds with multicast
   hellos, and describes them as point-to-point links, and its own address
   instead of the network.

``cost <n>``
   Cost of sending over the interface, 10 by default.

``priority <n>``
   Priority in the DR election, 1 by default. A router with priority 0 never
   becomes DR or BDR.

``hello-interval <seconds>``, ``dead-interval <seconds>``
   10 and 40 seconds by default, the dead interval is 4 times the hello
   interval if only that is given. Neighbors have to use the same values.

``retransmit-interval <seconds>``, ``transmit-delay <seconds>``
   5 and 1 second by default.

``poll-interval <seconds>``
   120 seconds by default, how often the neighbors of an NBMA network which
   are down get a hello.

``passive``
   The network of the interface is advertised, but OSPF sends and accepts no
   packets on it.

``delete ospf interface <interface>`` disables OSPF on it.

The neighbors on NBMA networks are configured with
``set ospf neighbor <address> [priority <n>]``, the interface is the one on
the network of the address. A router which can become DR sends its hellos to
the neighbors which can too, the DR and the BDR to all of them, the others
only to the DR and the BDR. A neighbor which goes down stays, and is polled.
``delete ospf neighbor <address>`` removes it.

Authentication
--------------

The packets of an interface, or of a virtual link, are authenticated with
``set ospf authentication interface <interface>`` or
``set ospf authentication virtual-link <router-id> area <transit-area>`` and
one of:

``password <password>``
   A simple password of up to 8 characters. It is sent in clear text, so it
   only keeps routers which are configured wrong out.

``key-id <id> key <key> [algorithm hmac-sha-256|hmac-sha-384|hmac-sha-512]``
   Cryptographic authentication with an HMAC-SHA key of RFC 5709, the
   algorithm is hmac-sha-256 by default. A packet is signed with the key
   added last, and accepted with any of the keys, so a key is changed by
   adding the new one on all routers, then removing the old one with
   ``delete ospf authentication ... key-id <id>``. A neighbor whose
   sequence numbers go back is not listened to, against replayed packets.
   The keyed MD5 of RFC 2328 is not supported.

``delete ospf authentication`` without ``key-id`` turns the authentication of
the interface or the virtual link off. All routers of a network have to use
the same authentication.

Areas
-----

An area exists while an interface is in it, or while it has configuration of
its own. VPP is an area border router when it has interfaces in more than one
area, it then describes the networks of each area to the others in
summary-LSAs. ``set ospf area <area-id>`` configures an area with one of:

``stub [no-summary] [default-cost <n>]``
   A stub area gets no AS-external-LSAs, the area border routers advertise a
   default route into it instead, with the given cost, 1 by default. With
   ``no-summary`` the default route is the only summary-LSA of the area.
   All routers of the area have to agree that it is a stub area.

``nssa [no-summary] [default-originate] [translate candidate|always|never] [default-cost <n>]``
   A not-so-stubby area gets no AS-external-LSAs either, but it can have AS
   boundary routers, which describe their networks in NSSA-LSAs. One area
   border router of the NSSA translates these into AS-external-LSAs for the
   rest of the AS: the one with ``translate always``, else the candidate with
   the highest router-id. ``never`` keeps VPP out of the election. With
   ``no-summary`` the area border routers advertise a default route instead of
   the summary-LSAs, with ``default-originate`` they advertise one in an
   NSSA-LSA, both with the given cost, 1 by default. All routers of the area
   have to agree that it is an NSSA.

``range <prefix> [not-advertise] [cost <n>]``
   The networks of the area in the range are advertised to the other areas as
   one network. Its cost is the largest cost of the networks in it, unless one
   is given. With ``not-advertise`` the networks of the range are not
   advertised to the other areas at all.

``virtual-link <router-id>``
   A link of the backbone to the area border router with the router-id,
   through the area, which is then a transit area. It connects an area border
   router without an interface in the backbone, or a partitioned backbone.
   The link is up while the other end is reachable in the transit area, and
   its cost is the cost of the path there. It takes ``hello-interval``,
   ``dead-interval``, ``retransmit-interval`` and ``transmit-delay``, the
   router at the other end has to use the same hello and dead intervals. The
   backbone, stub areas and NSSAs can not be transit areas.

``delete ospf area <area-id>`` with ``stub``, ``nssa``, ``range <prefix>`` or
``virtual-link <router-id>`` removes the configuration again.

Networks outside of OSPF
------------------------

VPP is an AS boundary router when it describes networks outside of OSPF in
AS-external-LSAs. These go to all areas but the stub areas and the NSSAs. The
networks also go into the NSSAs VPP is in, in NSSA-LSAs.

``set ospf external <prefix>``
   Describes a network.

``set ospf redistribute connected|static``
   Describes the routes of a source in the FIB. ``connected`` are the networks
   of the interfaces OSPF does not run on, ``static`` the routes from the API
   and the CLI. The FIB does not tell about changes of the routes, it is walked
   every 5 seconds while a source is redistributed, a change takes up to that
   long to show.

Both take ``metric <n>``, 20 by default, ``type 1|2``, 2 by default, and
``tag <n>``. The cost of a route with a type 1 metric is the metric plus the
cost of the path to the AS boundary router, a type 2 metric is larger than
any path inside the AS. A configured network wins over a redistributed one.
``delete ospf external <prefix>`` and
``delete ospf redistribute connected|static`` stop describing them.

Graceful restart
----------------

A neighbor which restarts gracefully announces it with a grace-LSA, and keeps
forwarding with the routes it had. VPP helps it: until the neighbor is back,
or the grace period it gave ends, VPP keeps describing it as fully adjacent,
also when its hellos stop. The help ends early when the topology changes, as
the routes of the neighbor are no longer right then.

``set ospf graceful-restart [no-strict-lsa-checking] [planned-only]``
   Configures the help, which is on by default. With
   ``no-strict-lsa-checking`` it goes on when the topology changes, with
   ``planned-only`` only neighbors which give the reason of their restart get
   it.

``delete ospf graceful-restart``
   Stops helping.

VPP can not restart gracefully itself, its control plane and its forwarding
are one process.

YAML configuration
------------------

With a YAML startup configuration, the instance of a VRF is the ``ospf`` key
of its ``ip4`` section in ``router``: ``router.ip4.ospf`` for the default VRF,
``router.vrfs.<name>.ip4.ospf`` for the others. It is applied after the
interfaces have their addresses and VRFs, and has the settings of the commands
above:

.. code-block:: yaml

   router:
     ip4:
       ospf:
         router-id: 10.0.0.1
         graceful-restart: { strict-lsa-checking: false }
         interfaces:
           tap0:
             area: 0
             network: point-to-point
             hello-interval: 5
             authentication:
               keys:
                 1: { algorithm: hmac-sha-256, key: secret }
           tap1: { area: 1, passive: true }
           tap2: { area: 2, network: non-broadcast }
         neighbors:
           10.2.0.2: { priority: 0 }
         areas:
           1:
             stub: true
             no-summary: true
             default-cost: 10
             ranges:
               10.30.0.0/16: { cost: 30 }
           2:
             virtual-links:
               10.0.0.3:
                 hello-interval: 5
                 authentication: { password: secret }
           3: { nssa: true, default-originate: true, translate: always }
         externals:
           203.0.113.0/24: { metric: 100, type: 1, tag: 65000 }
         redistribute:
           connected: {}
           static: { metric: 20 }

The interfaces are keyed by their names, the NBMA neighbors by their
addresses, the areas by their ids, the ranges and the external networks by
their prefixes, the virtual links by the router-id of the other end,
``redistribute`` by the source and the authentication keys by their ids. The keys of
each are the parameters of the commands, with the same defaults.
``src/examples/config/ospf.yaml`` is a complete example.

Showing the state
-----------------

``show ospf``
   The instances, with their router-id, the number of areas, interfaces and
   neighbors, whether VPP is an area border router or an AS boundary router,
   and how it helps restarting neighbors.

``show ospf interface [<interface>]``
   The interfaces with their area, state, address, DR and BDR, and the key
   which signs their packets. Virtual links are shown as
   ``vlink-<router-id>``.

``show ospf neighbor``
   The neighbors with their state, the seconds until they are declared down,
   the time since their state changed, and the reason of their restart while
   VPP helps them.

``show ospf area``
   The areas with their type, interfaces, LSAs and ranges. The type of an
   NSSA says whether VPP translates its NSSA-LSAs.

``show ospf database [<type>] [area <area-id>] [detail]``
   The link state database, ``detail`` shows the contents of the LSAs. The
   type is one of ``router``, ``network``, ``summary``, ``asbr-summary``,
   ``external``, ``nssa-external``, ``opaque-link``, ``opaque-area`` and
   ``opaque-as``.

``show ospf route``
   The routes OSPF calculated. The networks of the interfaces of VPP are among
   them, but they are not installed in the FIB.

All of them take ``| json``.
