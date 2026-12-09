.. _isis_plugin:

IS-IS
=====

The isis plugin implements IS-IS (ISO 10589), the link state routing protocol,
for IPv4 (RFC 1195) and IPv6 (RFC 5308). VPP exchanges routes with the other
IS-IS routers of its networks and installs the ones it calculates in the FIB,
with equal cost multipath.

Each VRF has its own IS-IS instance, with its own system id, areas and routes.
The plugin supports:

* level 1, level 2 and level 1-2 routers and circuits
* broadcast networks with the election of the designated intermediate system
  (DIS) and its pseudonode, and point-to-point networks with the three-way
  handshake (RFC 5303)
* passive interfaces
* wide metrics (RFC 5305), the dynamic hostname (RFC 5301) and LSPs in
  several fragments
* level 1 routes described in level 2 by a level 1-2 router, and the default
  route of a level 1 router to the nearest attached level 1-2 router
* multi-topology (RFC 5120), IPv6 with a topology of its own
* the connected and static routes of the FIB described in the LSPs
* authentication with a cleartext password, or with HMAC-SHA keys (RFC 5310)
* helping neighbors which restart gracefully (RFC 8706)

Narrow metrics, the routing of CLNP, a graceful restart of VPP itself and
traffic engineering are not supported.

IS-IS PDUs are not IP packets, they come in LLC frames. The plugin receives
them from the osi plugin, which has to be loaded. The linux-cp plugin can
send IS-IS frames to Linux instead, the two can not be used together.

Getting started
---------------

IS-IS starts in a VRF when it gets a NET, the area address and the system id
of the router, and runs on the interfaces it is enabled on. The interface takes
the VRF of its IPv4 table:

.. code-block:: console

   vpp# set interface ip address GigabitEthernet0/8/0 192.0.2.1/24
   vpp# set interface state GigabitEthernet0/8/0 up
   vpp# set isis net 49.0001.1921.6800.1001.00
   vpp# set isis interface GigabitEthernet0/8/0

The NET is written in hex digits with dots, the area address comes first, then
the six octets of the system id, then the selector 00. A router has up to
three areas, with the same system id, another ``set isis net`` adds one,
``delete isis net <net>`` removes one.

``delete isis`` stops the instance and removes its routes from the FIB, the
commands take ``vrf <table-id>`` for a VRF other than 0.

The routes IS-IS installs have the ``isis`` FIB source, routes from the API and
the CLI win over them.

The router
----------

``set isis router`` sets the parameters of the instance, the ones not given
stay:

``is-type level-1|level-1-2|level-2-only``
   The levels of the router, level-1-2 by default. A level 1 router knows the
   routers of its area, and sends the traffic to other areas to the nearest
   level 1-2 router which reaches them. Level 2 connects the areas.

``overload on|off``
   With the overload bit, other routers send no traffic through VPP, only to
   its networks.

``multi-topology on|off``
   IPv6 has its own topology (RFC 5120), so links which do not carry IPv6 do
   not get IPv6 traffic. All routers of a level have to agree.

``lsp-lifetime <seconds>``, ``lsp-refresh-interval <seconds>``
   1200 and 900 seconds by default, the refresh interval has to be less than
   the lifetime.

``lsp-mtu <bytes>``
   The size of the largest LSP, 1492 by default. It may not be larger than the
   MTU of any link of the level, the content of the LSPs of VPP is split into
   fragments of this size.

``set isis hostname <name>`` gives the name of the router to the others
(RFC 5301), they show it next to its system id. ``delete isis hostname``
removes it.

Interfaces
----------

``set isis interface <interface>`` enables IS-IS on an interface, or changes its
parameters:

``circuit-type level-1|level-1-2|level-2``
   The levels on the interface, level-1-2 by default. Only the levels of the
   router run on it.

``network broadcast|point-to-point``
   Type of the network, point-to-point for point-to-point interfaces and
   broadcast for the others by default. A broadcast network elects a DIS for
   each level, which describes the network in a pseudonode LSP and sends the
   CSNPs. On a point-to-point network the two routers become adjacent with the
   three-way handshake, an Ethernet link to a single router is best configured
   as point-to-point.

``metric <n>``
   Metric of sending over the interface, 10 by default, a wide metric of up to
   16777214.

``priority <n>``
   Priority in the DIS election, 64 by default, up to 127. The router with
   the highest priority wins, then the one with the highest MAC address.

``hello-interval <seconds>``, ``hello-multiplier <n>``
   10 seconds and 3 by default, a neighbor is declared down after this many
   hello intervals without a hello. The DIS sends its hellos three times as
   often.

``csnp-interval <seconds>``, ``psnp-interval <seconds>``, ``retransmit-interval <seconds>``
   10, 2 and 5 seconds by default: how often the DIS describes its database,
   how long VPP waits to acknowledge or request LSPs, and when it sends an LSP
   again which was not acknowledged on a point-to-point network.

``passive``
   The networks of the interface are advertised, but IS-IS sends and accepts no
   PDUs on it.

``delete isis interface <interface>`` disables IS-IS on it.

VPP advertises the IPv4 and the global IPv6 networks of its interfaces. The
next hops of its routes are the IPv4 addresses and the IPv6 link-local
addresses of the neighbors, which they give in their hellos.

Authentication
--------------

The hellos of an interface are authenticated with
``set isis authentication interface <interface>``, the LSPs and SNPs of a level
with ``set isis authentication level 1|2``, and one of:

``password <password>``
   A cleartext password. It is sent as it is, so it only keeps routers which
   are configured wrong out.

``key-id <id> key <key> [algorithm hmac-sha-256|hmac-sha-384|hmac-sha-512]``
   Cryptographic authentication with an HMAC-SHA key of RFC 5310, the
   algorithm is hmac-sha-256 by default. A PDU is signed with the key added
   last, and accepted with any of the keys, so a key is changed by adding the
   new one on all routers, then removing the old one with
   ``delete isis authentication ... key-id <id>``. HMAC-MD5 is not supported.

``delete isis authentication`` without ``key-id`` turns the authentication of
the interface or the level off. All routers of a network, or of a level, have to
use the same authentication. A PDU with authentication is accepted when none is
configured.

Levels and areas
----------------

A level 1-2 router which reaches other areas in level 2 sets the attached bit in
its level 1 LSP, the level 1 routers of its area then have a default route to
the nearest such router. It also describes the routes of its level 1 in its
level 2 LSP, and these reach the other areas. Routes which a router describes
in level 1 with the down bit of RFC 5302 came from level 2, they do not go up
again. A route of level 1 wins over one of level 2.

Routes outside of IS-IS
-----------------------

``set isis redistribute connected|static [metric <n>] [level level-1|level-1-2|level-2]``
   Describes the routes of a source in the FIB in the LSPs of the levels,
   level 2 by default, with the metric, 0 by default. ``connected`` are the
   networks of the interfaces IS-IS does not run on, ``static`` the routes from
   the API and the CLI. The FIB does not tell about changes of the routes, it
   is walked every 5 seconds while a source is redistributed, a change takes up
   to that long to show.

``delete isis redistribute connected|static`` stops describing them.

Graceful restart
----------------

A neighbor which restarts gracefully sets the restart request bit in its
hellos, and keeps forwarding with the routes it had. VPP helps it: the
adjacency stays up, VPP acknowledges the request in its hellos and sends it the
CSNPs, so the neighbor gets its database back quickly. A neighbor which sets the
suppress adjacency bit is not described in the LSPs of VPP until it clears it.

``set isis graceful-restart [planned-only]``
   Configures the help, which is on by default. With ``planned-only`` only
   neighbors which announced a planned restart get it.

``delete isis graceful-restart``
   Stops helping.

VPP can not restart gracefully itself, its control plane and its forwarding
are one process.

YAML configuration
------------------

With a YAML startup configuration, the instances are the ``isis`` key of the
``router`` section, keyed by the names of their VRFs under ``instances``:
``default``, or a VRF of ``router.vrfs``. They are applied after the interfaces
have their addresses and VRFs, and have the settings of the commands above:

.. code-block:: yaml

   router:
     isis:
       instances:
         default:
           net: [49.0001.1921.6800.1001.00]
           is-type: level-2-only
           hostname: vpp
           multi-topology: true
           level-2-authentication:
             keys:
               1: { algorithm: hmac-sha-256, key: secret }
           graceful-restart: { planned-only: true }
           interfaces:
             tap0: { passive: true }
             tap1:
               network: point-to-point
               metric: 20
               authentication: { password: secret }
           redistribute:
             static: { metric: 20 }

``net`` is a list of NETs, the interfaces are keyed by their names,
``redistribute`` by the source and the authentication keys by their ids. The
keys of each are the parameters of the commands, with the same defaults, the
authentication of the levels is ``level-1-authentication`` and
``level-2-authentication``. ``src/examples/config/isis.yaml`` is a complete
example.

Showing the state
-----------------

``show isis``
   The instances, with their system id, hostname, levels, areas, the number of
   interfaces and adjacencies, whether VPP is attached or overloaded, and how
   it helps restarting neighbors.

``show isis interface [<interface>]``
   The interfaces with their network type, levels, state, metric, the DIS of
   each level, and the key which signs their hellos.

``show isis adjacency``
   The neighbors with their levels, state, MAC address, the seconds until they
   are declared down, the time since their state changed, and whether VPP
   helps them restart.

``show isis database [level-1|level-2] [detail]``
   The link state database, ``detail`` shows the contents of the LSPs.

``show isis route``
   The routes IS-IS calculated. The networks of the interfaces of VPP are among
   them, but they are not installed in the FIB.

All of them take ``| json``.
