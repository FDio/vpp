.. _bgp_plugin:

BGP
===

The bgp plugin implements BGP-4 (RFC 4271), the routing protocol between
autonomous systems. VPP exchanges IPv4 and IPv6 unicast routes with its
peers, chooses the best path of each network and installs it in the FIB.

The plugin supports:

* eBGP and iBGP peers, in any VRF, with 4-octet ASNs (RFC 6793)
* IPv4 and IPv6 unicast (RFC 4760), on sessions over IPv4 or IPv6
* peers on IPv6 link-local addresses (RFC 2545)
* IPv4 routes with IPv6 next hops over sessions over IPv6 (RFC 8950)
* route refresh (RFC 2918) and End-of-RIB markers (RFC 4724)
* the error handling of RFC 7606: an UPDATE with invalid attributes
  withdraws its routes instead of closing the session
* TCP-AO (RFC 5925) and TCP-MD5 (RFC 2385) keys, and GTSM (RFC 5082)
* sessions sent with DSCP CS6, network control
* tracking of the next hops in the FIB, a path whose next hop is unreachable
  is not used
* ECMP over the equal paths of a network
* route reflection (RFC 4456)
* confederations (RFC 5065)
* graceful restart (RFC 4724) of the sessions
* more paths of a network with their identifiers, add-path (RFC 7911)
* BFD of the peers with the bfd plugin (RFC 5882, RFC 9384)
* a maximum number of routes of a peer (RFC 4486)
* import and export policies, and the default of RFC 8212: no routes are
  exchanged with an eBGP peer without them
* originating networks and the connected and static routes of the FIB
* communities (RFC 1997), and the meaning of the well-known ones
* extended (RFC 4360) and large (RFC 8092) communities
* EVPN (RFC 7432) over VXLAN (RFC 8365), with multihoming, ARP suppression and
  the detection of duplicate MAC addresses, and IP prefixes in it (RFC 9136)
* peer groups, and peers which are accepted from a prefix
* RPKI origin validation (RFC 6811) with RTR caches (RFC 8210)
* route flap dampening (RFC 2439), aggregates, and the exchange of routes
  between VRFs by their route targets
* extended messages (RFC 8654) and enhanced route refresh (RFC 7313)
* texts with the shutdown and the reset of a session (RFC 9003)
* monitoring by BMP stations (RFC 7854), counters in the stats segment, and a
  binary API with events

IP VPNs and EVPN over MPLS are not supported.

Getting started
---------------

BGP starts when it gets an ASN and a router ID, which is an IPv4 address.
A peer is added with its address and AS:

.. code-block:: console

   vpp# set bgp asn 65000 router-id 10.0.0.1
   vpp# set bgp neighbor 192.0.2.2 remote-as 65001 import-policy all export-policy all
   vpp# set bgp policy all term 10
   vpp# set bgp network 10.10.0.0/24

The peer is eBGP, its AS differs, so it needs the policies to exchange
routes. ``delete bgp`` stops BGP, closes the sessions and removes its routes
from the FIB. Its configuration is gone with it.

The commands take ``vrf <table-id>`` for a VRF other than 0. A VRF uses the
settings of VRF 0, or its own ones from
``set bgp asn <asn> router-id <address> ... vrf <table-id>``, with the
defaults of those it does not give.

Neighbors
---------

``set bgp neighbor <address> remote-as <asn>`` adds a peer, or changes it. A
change restarts the session, unless only the description, the policies, the
maximum number of prefixes or the TCP-AO keys changed. The other parameters
are:

``local-address <address>``
   Source of the connections to the peer. The route to the peer chooses it if
   it is not given.

``interface <name>``
   The link of a peer on an IPv6 link-local address, which it needs. The
   interface is part of the peer, ``delete bgp neighbor`` and ``clear bgp
   neighbor`` take it too. Over the session VPP sends the IPv6 unicast routes
   with a global address of the interface and its link-local one as the next
   hop, or the link-local one alone if the interface has no global address
   of its own, those an unnumbered interface borrows are not on the link,
   and installs the routes of the peer with its link-local next hop on the
   interface.

``description <text>``
   Shown with the peer.

``hold-time <seconds>``, ``keepalive <seconds>``
   90 seconds by default, the lower hold time of the two speakers is used, the
   keepalive time is a third of it if not given.

``connect-retry <seconds>``
   Time between the attempts to connect, 30 seconds by default.

``maximum-prefix <n>``
   The routes of a family which the import policy accepts from the peer. When
   the peer sends more, VPP closes the session with the Cease of RFC 4486 and
   does not start it again until ``clear bgp neighbor`` or a change of the
   peer, or until ``maximum-prefix-restart <seconds>`` passed. A warning is
   logged at 90 % of the routes. ``show bgp neighbors`` shows the number of
   accepted routes.

``passive``
   VPP does not connect, it waits for the peer.

``route-reflector-client``
   The iBGP peer is a client of VPP as a route reflector, see below.

``graceful-restart enable|disable``
   Graceful restart with the peer, see below, enabled by default.

``bfd``, ``bfd-interval <ms>``, ``bfd-multiplier <n>``
   A BFD session follows the established session, with 300 ms between the
   packets and 3 of them which may be lost by default. When BFD finds the peer
   down, VPP closes the session with the Cease of RFC 9384, without a graceful
   restart. The session is single-hop on the interface of a peer on an attached
   network, else multihop, which the bfd plugin has only in VRF 0. A BFD
   session which exists already is used. BFD needs the bfd plugin, and changes
   without a restart.

``add-path receive|send|both``
   Path identifiers of RFC 7911 in the families of the peer, where it agrees.
   With ``receive`` the peer may send more paths of a network, which count
   for ECMP like the paths of different peers. With ``send`` VPP sends all
   the usable paths of a network to the peer, not only the best one.

``shutdown``, ``shutdown-message <text>``
   No session with the peer, an established one is closed. The peer gets the
   text with it, RFC 9003, up to 255 octets.

``next-hop-self``
   VPP is the next hop of all the IPv4 and IPv6 routes to the peer, also of
   those an iBGP peer gets from an eBGP one.

``local-as <asn>``
   The AS which the peer sees in place of the one of the VRF. With ``dual-as``
   the paths to the peer have the one of the VRF after it, with
   ``prepend-inbound`` it is in front of the received paths.

``allowas-in <n>``, ``allowas-out``
   A received path may have the AS of VPP n times, by default it is a loop.
   With ``allowas-out`` the peer also gets the routes whose path has its own
   AS.

``first-as-check disable``
   The paths of the eBGP peer do not have to begin with its AS, as those of a
   route server.

``remove-private-as only-private|all``
   The eBGP peer gets no private ASNs, of the paths which have no others, or of
   all paths.

``advertisement-interval <seconds>``
   Time between the advertisements of the same network. Withdrawals do not wait
   for it. 0 by default.

``peer-group <name>``
   The peer has the settings of the group, see below.

``address-family ipv4-unicast|ipv6-unicast|l2vpn-evpn``
   The families of the session, repeated for several. The unicast family of the
   address of the peer by default. IPv6 routes go only over a session over
   IPv6, their next hop is the address of the session. IPv4 routes go over a
   session over IPv6 if the peer agrees to the extended next hop encoding of
   RFC 8950, which VPP offers there, with IPv6 next hops. VPP drops the IPv4
   packets received on an interface without an IPv4 address, the link to
   such a peer needs one, or to be unnumbered with ``set interface
   unnumbered``.

``ttl-security <hops>``
   GTSM of RFC 5082: VPP sends with TTL 255 and drops the segments from the
   peer which come with a TTL below 255 minus the hops.

``import-policy <name>``, ``export-policy <name>``
   Policies of the routes received from the peer and of those advertised to
   it, see below.

``key algorithm <algorithm> secret <text>|secret-hex <hex> ...``
   A key which signs the TCP segments of the session. The algorithm is
   ``tcp-md5`` for the TCP MD5 signature option, or ``hmac-sha-1-96`` or
   ``aes-128-cmac-96`` for TCP-AO, which also takes ``send-id <n>`` and
   ``recv-id <n>``, the KeyIDs of the key, and ``exclude-options``. ``key``
   is repeated for several TCP-AO keys, the first one is the preferred one:
   a new connection sends with it. A peer has one TCP-MD5 key.

When only the TCP-AO keys of a peer change, its established session goes on,
as RFC 5925 section 7.5.2 describes: the new keys are added, the peer is
asked to send with the preferred one, then the keys which are gone are
deleted. A key which is in use can not be deleted, and a key can not keep
its KeyIDs with another secret, such changes restart the session, as a
change of a TCP-MD5 key does. To change a key without a restart, set the
neighbor with the new key first and the old one after it, then with the new
one alone once both sides send with it, which ``show session verbose 2``
shows. The other parameters stay as they are:

.. code-block:: console

   vpp# set bgp neighbor 192.0.2.2 remote-as 65001 import-policy all export-policy all key algorithm aes-128-cmac-96 secret new send-id 2 recv-id 2 key algorithm aes-128-cmac-96 secret old send-id 1 recv-id 1
   vpp# set bgp neighbor 192.0.2.2 remote-as 65001 import-policy all export-policy all key algorithm aes-128-cmac-96 secret new send-id 2 recv-id 2

``delete bgp neighbor <address>`` removes a peer, ``clear bgp neighbor
<address> [message <text>]`` restarts its session. The last text of a peer is
in ``show bgp neighbors``, octets which can not be printed are dots there.

Peer groups
~~~~~~~~~~~

``set bgp peer-group <name>`` has the parameters of ``set bgp neighbor``, also
``remote-as``, for the peers with ``peer-group <name>``. What the peer has
itself wins over the group. A flag of the group, such as ``passive``, can not be
turned off for a member. A change of the group changes its members, whose
sessions restart if a change of the peer would do so.

.. code-block:: console

   vpp# set bgp peer-group leafs remote-as 65001 import-policy all export-policy all
   vpp# set bgp neighbor 192.0.2.2 peer-group leafs
   vpp# set bgp listen-range 198.51.100.0/24 peer-group leafs limit 50

``set bgp listen-range <prefix> peer-group <name>`` accepts the connections of
all addresses in the prefix. VPP does not connect to them. Such a peer has the
settings of the group and exists while its session does, at most ``limit`` of
them, 100 by default. The group needs ``remote-as``. The key of a group is also
the one of the range. A neighbor with an address in the range is not part of it.

Routes
------

``set bgp network <prefix>`` originates a route of a network, ``delete bgp
network <prefix>`` withdraws it. The network does not have to be in the FIB.

``set bgp redistribute connected|static|ospf|isis [address-family <family>]
[med <n>]`` originates the routes of a source in the FIB: ``connected`` the
networks of the interfaces, ``static`` the routes from the API and the CLI,
``ospf`` and ``isis`` the routes of the OSPF and IS-IS plugins, none while the
plugin is not loaded. The FIB is walked every 5 seconds while a source is
redistributed. A network wins over a redistributed route of the same prefix.

The best path of a network is chosen as RFC 4271 describes: the highest
LOCAL_PREF, a route of VPP itself, the shortest AS path, the lowest origin,
the lowest MED of the routes from the same neighbor AS, eBGP over iBGP, the
lowest router ID, which is the ORIGINATOR_ID of a reflected route, the
shorter CLUSTER_LIST and the lowest address of the peer.

``maximum-paths <n>`` of ``set bgp`` installs up to n paths of a network in
the FIB, ECMP: the best path and the paths which are equal to it up to the
router ID, those of eBGP peers only from the same neighbor AS. Paths with the
same next hop count once, the traffic is shared equally between the next
hops. Only the best path is advertised to the peers. It is 1 by default. With
``multipath-any-as`` the paths of eBGP peers may come from different ASes.

The best paths of the peers are installed in the FIB with the ``bgp-ebgp``
source, which wins over OSPF and loses to the routes of the API and the CLI,
or with the ``bgp-ibgp`` source, which loses to OSPF. Their next hops are
resolved recursively. A path whose next hop has no route in the FIB is not
used until it has one again.

The routes of eBGP peers go to iBGP peers with their next hop, the routes
of iBGP peers only to eBGP peers, unless VPP reflects them. VPP is the next hop of the routes it
originates and of all routes to eBGP peers, which get its AS prepended. A route with the NO_ADVERTISE community goes to no peer, one with
NO_EXPORT to no eBGP peer.

Aggregates
~~~~~~~~~~

``set bgp aggregate <prefix>`` originates a route of the network while there is
a best path of a network in it. Packets to it which no longer prefix takes are
dropped. With ``summary-only`` the networks in it are not advertised.

Dampening
~~~~~~~~~

``set bgp dampening`` does not use the IPv4 and IPv6 routes of eBGP peers while
they flap, RFC 2439. A withdrawal adds 1000 to the penalty of a route, a change
of its attributes 500. A route is suppressed above ``suppress <n>``, 2000 by
default, until its penalty is below ``reuse <n>``, 750. The penalty halves every
``half-life <seconds>``, 900, and a route is not suppressed for longer than
``max-suppress <seconds>``, four half-lives if not given. ``show bgp dampening`` shows the penalties,
``clear bgp dampening`` forgets them.

Routes between VRFs
~~~~~~~~~~~~~~~~~~~

With route targets the best paths of a VRF are used in others, without a
session between them:

.. code-block:: console

   vpp# set bgp route-targets vrf 1 import rt:65000:1 export rt:65000:2
   vpp# set bgp route-targets vrf 2 import rt:65000:2 export rt:65000:1

A VRF gets the IPv4 and IPv6 routes with one of its import route targets, where
``rt:*:<n>`` is the number of any AS. Their next hops are still resolved in the
VRF they come from. An imported route is not imported again from there. The
routes of a VRF have its export route targets in the others, those which a peer
of the VRF sent do not count, so that it can not choose where its routes go. The
default VRF is different, it has no export route targets, those of its routes
count.

Route reflection
----------------

VPP is a route reflector of RFC 4456 for its iBGP peers with
``route-reflector-client``, so they do not need sessions with each other.
It reflects the routes of a client to all iBGP peers, and those of the other
iBGP peers to the clients, with their next hop and attributes, and adds
ORIGINATOR_ID and its cluster ID to CLUSTER_LIST. The cluster ID is the
router ID, or ``cluster-id <address>`` of ``set bgp``. A route whose
ORIGINATOR_ID is the router ID of VPP, or whose CLUSTER_LIST has its cluster
ID, is a loop and is dropped, also when VPP is not a reflector.

.. code-block:: console

   vpp# set bgp asn 65000 router-id 10.0.0.1 cluster-id 10.0.0.100
   vpp# set bgp neighbor 10.0.0.2 remote-as 65000 route-reflector-client
   vpp# set bgp neighbor 10.0.0.3 remote-as 65000 route-reflector-client

A change of the cluster ID restarts the sessions of the VRF, a change of
``route-reflector-client`` the session of the peer.

Confederations
--------------

An AS can be split into member ASes of a confederation of RFC 5065, whose
speakers peer with eBGP among them, so the iBGP peers of a member AS do not
need sessions with those of the others. ``asn`` of ``set bgp`` is then the
member AS, ``confederation-id <asn>`` the AS which the peers outside the
confederation see, and ``confederation-peer <asn>``, repeated, the other
member ASes, up to 16.

.. code-block:: console

   vpp# set bgp asn 65001 router-id 10.0.0.1 confederation-id 64512 confederation-peer 65002
   vpp# set bgp neighbor 10.0.0.2 remote-as 65002
   vpp# set bgp neighbor 192.0.2.2 remote-as 65100 import-policy all export-policy all

A peer in another member AS gets the routes as an iBGP peer, with LOCAL_PREF,
MED and the next hop, and with the member AS in the AS_CONFED_SEQUENCE of the
AS path. It needs no policies, and its routes rank with those of the iBGP
peers in the choice of the best path, whose AS path length leaves out the
segments of the confederation. The peers outside the confederation see the
confederation ID in the OPEN and in the AS path, without the segments of the
member ASes. NO_EXPORT stays in the confederation, NO_EXPORT_SUBCONFED in the
member AS. ``show bgp neighbors`` shows such a peer with the type
``confed``. A change of the confederation restarts the sessions of the VRF.

Graceful restart
----------------

VPP advertises the graceful restart capability of RFC 4724 to its peers.
When the session of a peer which advertised it fails without a NOTIFICATION,
for example when the TCP connection is reset, VPP keeps the routes of the
peer in the RIB and the FIB as stale ones, and the traffic is still
forwarded. The routes which the peer does not send again go away with its
End-of-RIB once the session is back. All of them go if the session is not
back in the restart time of the peer, if the peer did not preserve its
forwarding state, or if its End-of-RIB does not come in the stale time.
``show bgp routes`` shows the stale routes.

In the other direction, VPP tells a peer that it preserved its forwarding
state when the session restarts, so the peer keeps the routes of VPP the
same way. After a restart of VPP the FIB is gone, so VPP does not, and the
peer removes its old routes at once.

``restart-time <seconds>``, 120 by default, and ``stale-time <seconds>``,
360 by default, of ``set bgp`` set the time a peer has to come back and the
time its stale routes stay after it did. The routes go at once when VPP
closes a session itself, by a NOTIFICATION, ``clear bgp neighbor``, a change
of the peer or the expiry of the hold timer.

EVPN
----

A VNI connects a bridge domain to those of the other VTEPs over VXLAN. The
peers which exchange its routes need the family ``l2vpn-evpn``:

.. code-block:: console

   vpp# create bridge-domain 10
   vpp# set bgp asn 65000 router-id 10.0.0.1
   vpp# set bgp neighbor 10.0.0.2 remote-as 65000 local-address 10.0.0.1 address-family l2vpn-evpn
   vpp# set bgp evpn vni 100 bridge-domain 10

``set bgp evpn vni <vni> bridge-domain <id>`` adds a VNI, or changes it, which
withdraws its routes and originates them again. A bridge domain has one VNI,
which is used while the bridge domain exists. ``delete bgp evpn vni <vni>``
removes it. A bridge domain can not be deleted while it has tunnels of a VNI.
The VNI needs the vxlan plugin. Its other parameters are:

``rt-set <name>``
   The route targets of ``set bgp evpn rt-set <name> import-rt ... export-rt
   ...`` in addition, repeated for several. A change of a set withdraws and
   originates the routes of the VNIs which have it, and of no others.

``arp-suppress``
   VPP answers the ARP requests and neighbor solicitations of the hosts for the
   IP addresses which the MAC/IP routes of the peers have, they are not flooded
   to the tunnels. VPP does not originate the IP addresses of its own hosts for
   the other VTEPs, except those of ``set bgp evpn route``.

``vrf <table-id>``
   The VRF of the peers, which is also the one of the VXLAN packets.

``local-address <address>``
   The local end of the tunnels, and the next hop of the routes. The router ID
   if not given. It has to be an address of VPP which the other VTEPs reach.

``rd <asn|ipv4>:<n>``
   The route distinguisher, ``<router ID>:<vni>`` if not given. Its number has
   16 bits, for a larger VNI it is the low bits of the VNI, or the next number
   which is free.

``import-rt rt:<asn|ipv4>:<n>``, ``export-rt rt:<asn|ipv4>:<n>``
   Route targets, repeated for several. ``rt:<asn>:<vni>`` if not given, with
   the low 16 bits of a 4-octet ASN. The VTEPs of an eBGP fabric have different
   ASNs, so they need the same route targets on all of them.

VPP originates an inclusive multicast route for the VNI, and a MAC/IP route
without an IP address for each MAC address on the other ports of the bridge
domain. The L2 FIB is walked every second for them. From the routes of the
peers with an import route target it makes a VXLAN tunnel to each VTEP, to
which it floods, and entries of the L2 FIB, which do not age. Nothing is
learned from the tunnels, and what comes from one does not go to another.

An address which moves from one VTEP to another is originated with a higher
sequence number, RFC 7432 section 15. An address of a static entry of the L2
FIB is originated as static, it does not move.

The next hop of an EVPN route is not changed, also not to an eBGP peer. The
terms of a policy with a prefix do not match EVPN routes, those with
communities do.

An import route target ``rt:*:<n>`` is the number of any AS, which is enough for
the VTEPs of an eBGP fabric with different ASNs.

``set bgp evpn route vni <vni> mac <address> [ip <address>] [static]``
originates a MAC/IP route of an address which VPP does not learn, for example
of a host which never sends. A static address does not move.

An address which moves 5 times in 180 seconds is a duplicate, RFC 7432 section
15.1: there are two hosts with it, or a loop. VPP logs it and neither uses nor
originates it any more, until ``clear bgp evpn duplicate-macs [vni <vni>] [mac
<address>]``. ``set bgp evpn duplicate-macs max-moves <n> time <seconds>``
changes the numbers, ``disable`` turns it off.

MPLS is not supported. The IP address of a received MAC/IP route is used by a
VNI of IP routing and by ARP suppression, and is passed on to the peers.

IP prefixes
~~~~~~~~~~~

A VNI with ``l3`` connects a VRF to those of the other VTEPs, RFC 9135 and RFC
9136. Its bridge domain has a BVI in that VRF and no other ports. Packets are
routed on both sides, in between they have the MAC addresses of the BVIs:

.. code-block:: console

   vpp# create bridge-domain 500
   vpp# create loopback interface mac 02:00:0a:00:00:01
   vpp# set interface ip table loop0 10
   vpp# set interface l2 bridge loop0 500 bvi
   vpp# set interface ip address loop0 10.255.0.1/32
   vpp# set interface state loop0 up
   vpp# set bgp evpn vni 9000 bridge-domain 500 l3 redistribute connected

``redistribute connected|static|ospf|isis``
   Originates the routes of the source in the FIB of the VRF, IPv4 and IPv6
   ones, repeated for several. The FIB is walked every 5 seconds for them.

``network <prefix>``
   Originates the prefix, repeated for several.

``vrf`` is still the VRF of the peers and of the VXLAN packets, that of the
prefixes is the one of the BVI. The BVI needs an address of the families which
are routed. Two VNIs can not have the same VRF of prefixes. The other
parameters are the same as above.

**The BVI needs a MAC address which no other VTEP has.** The default one of a
loopback or a BVI comes from its number, so it is the same on another VPP. The
routes of a VTEP with the MAC address of the BVI here are not used, which is
logged.

The routes of the peers go into the FIB with the source ``bgp-evpn``, which has
a lower priority than iBGP routes. Those of several VTEPs for a prefix are used
together with ``maximum-paths`` of ``set bgp``. A route with a gateway address
is resolved in the VRF, RFC 9136 section 4.1. A MAC/IP route with an IP address
and a second label gives a host route, VPP does not originate such ones. A route
with an Ethernet segment as its next hop is not used.

Multihoming
~~~~~~~~~~~

A host which is connected to several PEs is on an Ethernet segment, which has
an identifier of 10 octets, the same on all of them. The segments of other PEs
need no configuration. The MAC addresses of an all-active one are spread over
its PEs, each address uses one of them. They move at once when a PE withdraws
the segment. The addresses of a single-active one use the PE which originated
them, and another one after it is gone.

A port of VPP is on a segment with:

.. code-block:: console

   vpp# set bgp evpn segment 00:11:22:33:44:55:66:77:88:99 interface tap0

It has to be in the bridge domain of a VNI, a VLAN of a trunk is a
sub-interface with its own command. The segment is originated while the port is
up. ``delete bgp evpn segment interface <interface>`` takes it off the segment.
The other parameters are those of VPP in the segment, the last command gives
them for all of its ports:

``single-active``
   The host uses one of the PEs at a time.

``df-algorithm modulo|hrw|highest-preference|lowest-preference``
   The election of the designated forwarder of each VNI, RFC 8584 and RFC 9785.
   ``modulo`` if not given, and if the PEs do not have the same one. FRR has
   ``highest-preference``.

``df-preference <n>``
   The preference of VPP, 32767 if not given.

The designated forwarder is the only PE which sends the flooded packets of the
tunnels to the host. It is elected 3 seconds after the port is up, before that
VPP does not send them. What another PE of the segment flooded is never sent to
the host, as that PE did it itself. ``show errors`` counts the packets which are
dropped by ``bgp-evpn-es-filter``. An address which another PE has on the
segment is on the port here too. The VNIs of a segment need the same local
address.

Limits
------

VPP stops when it has no memory left, so new routes of the peers are refused
before that. The limits are of the routes of all peers in all VRFs, unlike
``maximum-prefix`` of a neighbor they do not close a session:

.. code-block:: console

   vpp# set bgp limits ipv4-unicast 1000000 l2vpn-evpn 100000 tunnels 2000

``ipv4-unicast <n>``, ``ipv6-unicast <n>``, ``l2vpn-evpn <n>``
   The routes of a family, before the import policy. There is no limit for
   IPv4 and IPv6 by default, and one of 262144 for EVPN.

``routes-per-vni <n>``
   The EVPN routes with the same VNI in a VRF, 32768 by default.

``tunnels <n>``
   The VXLAN tunnels which EVPN creates, 8192 by default. A tunnel which is
   refused is tried again every second.

``min-free-memory <MB>``
   What stays free of the main heap, 64 MB by default, or an eighth of a heap
   of less than 512 MB. The tables of BGP and of the FIB get bigger in steps,
   for which there has to be room as well. Routes and tunnels are refused while
   there is less, or while the stats segment has no room for the counters of
   the routes. Its default of 32 MB is not enough for a full IPv4 table, see
   ``size`` of ``statseg``. 0 turns both checks off.

A parameter which is not given gets its default, 0 is no limit. A route which
is there can always change, and the own routes of VPP are not limited. Once
the routes are below 90 % of a limit, or there is memory again, VPP asks the
peers for the refused routes with a ROUTE-REFRESH, at most every 30 seconds,
and less often, down to once an hour, while they are refused again.
Refused routes are logged at most every 10 seconds, ``show bgp limits`` and
``show bgp neighbors`` count them.

A peer which does not read what VPP sends does not use up the memory either:
VPP closes its session with a Cease when more than 64 MB wait for it.

Policies
--------

A policy is a list of terms. The first term which matches a route accepts
or rejects it, a route which matches no term is rejected, as is any route of
a policy which does not exist:

.. code-block:: console

   vpp# set bgp policy from-isp term 10 prefix 10.0.0.0/8 le 32 reject
   vpp# set bgp policy from-isp term 20 community 65001:100 local-pref 200
   vpp# set bgp policy from-isp term 30

``set bgp policy <name> term <n>`` adds a term, or replaces the term with the
number, the terms are in the order of their numbers. A route matches a term
if it matches all of its conditions:

``prefix <prefix>``
   The route is in the prefix, repeated for several, with the length of the
   prefix, or a length from ``ge <n>`` to ``le <n>``.

``ext-community <community>``
   The route has the extended community: ``rt:<asn>:<n>`` or
   ``rt:<ipv4>:<n>`` for a route target, ``soo:`` with the same for a route
   origin, or ``0x`` and the 8 octets of any type as hex digits.

``large-community <asn>:<n>:<n>``
   The route has the large community.

``community <community>``
   The route has the community, ``<asn>:<value>`` or one of ``no-export``,
   ``no-advertise`` and ``no-export-subconfed``.

``as-path-contains <asn>``
   The AS path of the route has the ASN.

``as-path-regex <expression>``
   The AS path matches the POSIX extended regular expression. The path is as in
   ``show bgp routes``, ``_`` is the begin or the end of an ASN: ``_65001$`` for
   the routes which AS 65001 originates, ``^$`` for those of the own AS.

``rpki valid|invalid|not-found``
   The state of the route, see below.

A term which accepts a route can change it:

``local-pref <n>``, ``med <n>``
   Set LOCAL_PREF and MED.

``prepend <n>``
   Prepend the local AS n times, in addition to the AS an eBGP peer gets.

``add-community <community>``, ``add-ext-community <community>``, ``add-large-community <community>``
   Add a community, repeated for several. The extended communities whose
   type is not transitive do not go to eBGP peers.

``delete-communities``
   Delete all communities of the route before others are added, but not the
   extended and the large ones.

``delete-community <community>``, ``delete-ext-community <community>``, ``delete-large-community <community>``
   Delete a community, repeated for several.

``next-hop <address>|peer-address|self|unchanged``
   The next hop of an IPv4 or IPv6 route. ``peer-address`` is for an import
   policy, the address of the peer which sent it, ``self`` and ``unchanged`` are
   for an export policy. A route to a peer should not get the address of that
   peer.

``reject`` rejects the routes which match. ``delete bgp policy <name> [term
<n>]`` deletes a term or the policy. A change of a policy applies to the
routes at once, without a route refresh, VPP keeps the received routes for
it.

RPKI
----

VPP knows from validated ROA payloads, VRPs, which AS may originate a network,
RFC 6811. It gets them from caches, which are servers such as Routinator or
StayRTR, with RTR of RFC 8210 or RFC 6810, or from the configuration:

.. code-block:: console

   vpp# set bgp rpki cache 192.0.2.10 port 3323
   vpp# set bgp rpki roa 198.51.100.0/24 origin-as 65001 max-length 25
   vpp# set bgp rpki reject-invalid

A route is ``valid`` if a VRP has its network and origin AS, ``invalid`` if VRPs
only have its network with another AS or a shorter length, and else
``not-found``. That alone changes nothing, the terms of a policy with ``rpki``
decide about it, or ``reject-invalid``, which does not use the invalid routes
of any peer. The routes are looked at again when the VRPs change.

The port of a cache is 323 by default. ``refresh``, ``retry`` and ``expire`` are
the seconds between the queries, 3600, between the attempts after a failure,
600, and until the VRPs of a cache which is gone are not used any more, 7200. A
cache with version 1 of the protocol sends its own ones. The connection has no
encryption, the cache should be on a network which is trusted.

``show bgp rpki caches`` and ``show bgp rpki roas`` show the caches and the VRPs,
``show bgp rpki validate <prefix> origin-as <asn>`` the state of a route.

Monitoring
----------

``set bgp bmp <address> port <port>`` connects to a BMP station, RFC 7854. It
gets the sessions of all peers with their OPENs and NOTIFICATIONs, their routes
as the peers sent them, before the import policy, and the number of the routes
every 60 seconds. A station which connects later gets the routes which are there
first, no faster than it reads them. VPP disconnects one when more than 64 MB
wait for it, and connects to one which is gone after ``retry <seconds>``, 30 by
default. ``show bgp bmp`` shows the stations.

The stats segment has counters, which are set every 5 seconds:

``/bgp/<name>``
   ``neighbors-configured``, ``neighbors-established``, ``destinations``,
   ``attributes``, ``damped-routes``, ``rpki-vrps``, ``free-memory`` in octets,
   ``low-memory``, which is 1 while routes are refused for it, and ``routes``
   and ``refused`` of each family in ``ipv4-unicast``, ``ipv6-unicast`` and
   ``l2vpn-evpn``, where the last one also has ``tunnels`` and ``macs``.

``/bgp/neighbors/<table-id>/<address>/<name>``
   ``established``, ``established-count``, ``messages-received``,
   ``messages-sent``, ``updates-received``, ``updates-sent``,
   ``routes-received``, ``routes-accepted`` and ``routes-refused`` of a peer.
   The address of a peer on a link-local one has ``%`` and the index of its
   interface.

Binary API
----------

``bgp.api`` has messages for all of the configuration, and dumps of the state.
Those which set something replace it, as the commands do, ``bgp.api`` says which
default 0 stands for. ``bgp_get_last_error`` has the text of the last error, which the
return value does not have. ``bgp_route_get`` returns the routes in parts: all
paths, the best ones, or those received from or advertised to a peer.

A client of ``want_bgp_events`` gets ``bgp_neighbor_event`` when a session comes
up or goes down, with the reason, and ``bgp_route_refused_event`` when routes are
refused by a limit, at most as often as the log has it. A client which does not
read its queue misses events.

YAML configuration
------------------

The ``bgp`` key of the ``router`` section enables BGP with its neighbors and
policies, the ``bgp`` key of ``ip4`` and ``ip6`` of a VRF has its networks
and redistributed sources:

.. code-block:: yaml

   router:
     vrfs:
       blue:
         table-id: 1
         ip4:
           bgp:
             networks: [203.0.113.0/24]
     ip4:
       bgp:
         networks: [10.10.0.0/24]
         redistribute:
           connected: { med: 10 }
           static: {}
     ip6:
       bgp:
         networks: ["2001:db8:10::/48"]
     bgp:
       asn: 65000
       router-id: 10.0.0.1
       vrfs:
         blue: { asn: 65100, router-id: 10.0.0.2 }
       policies:
         from-peer:
           terms:
             - { prefixes: [10.0.0.0/8], le: 32, action: reject }
             - { community: "65001:100", local-pref: 200 }
             - {}
         to-peer:
           terms:
             - { prefixes: [10.10.0.0/16], le: 24, add-communities: ["65000:1"] }
       neighbors:
         - address: 192.0.2.2
           remote-as: 65001
           import-policy: from-peer
           export-policy: to-peer
           keys:
             - { algorithm: aes-128-cmac-96, send-id: 1, recv-id: 1, secret: change-me }
         - address: 2001:db8::2
           remote-as: 65000
           address-families: [ipv6-unicast]
         - address: 198.51.100.2
           vrf: blue
           remote-as: 65200
           passive: true

``evpn-vnis`` is the list of the VNIs of EVPN:

.. code-block:: yaml

   router:
     bgp:
       asn: 65000
       router-id: 10.0.0.1
       evpn-vnis:
         - vni: 100
           bridge-domain: 10
           local-address: 10.0.0.1
           import-rts: ["rt:65000:100"]
           export-rts: ["rt:65000:100"]
         - vni: 9000
           bridge-domain: 500
           l3: true
           redistribute: [connected]
           networks: [198.51.100.0/24]

``evpn-segments`` is the list of the ports on Ethernet segments:

.. code-block:: yaml

   router:
     bgp:
       evpn-segments:
         - esi: "00:11:22:33:44:55:66:77:88:99"
           interface: tap0
           df-algorithm: highest-preference
           df-preference: 40000

``limits`` has the limits, the ones which are absent have their defaults:

.. code-block:: yaml

   router:
     bgp:
       limits: { ipv4-unicast: 1000000, routes-per-vni: 10000, min-free-memory: 128 }

The other keys are those of the commands above:

.. code-block:: yaml

   router:
     ip4:
       bgp:
         aggregates:
           - { prefix: 10.10.0.0/16, summary-only: true }
     bgp:
       peer-groups:
         leafs: { remote-as: 65001, import-policy: all, export-policy: all }
       listen-ranges:
         - { prefix: 198.51.100.0/24, peer-group: leafs, limit: 50 }
       route-targets:
         - { vrf: blue, import: ["rt:65000:1"], export: ["rt:65000:2"] }
       dampening: { enable: true, half-life: 600 }
       rpki:
         reject-invalid: true
         caches:
           - { address: 192.0.2.10, port: 3323 }
         roas:
           - { prefix: 198.51.100.0/24, origin-as: 65001, max-length: 25 }
       bmp-stations:
         - { address: 192.0.2.11, port: 5000 }
       evpn-duplicate-macs: { max-moves: 10, time: 60 }
       evpn-rt-sets:
         fabric: { import-rts: ["rt:*:300"], export-rts: ["rt:65000:300"] }
       evpn-vnis:
         - { vni: 300, bridge-domain: 30, arp-suppress: true, rt-sets: [fabric] }
       evpn-routes:
         - { vni: 300, mac: "02:00:00:00:00:c1", ip: 10.3.0.6, static: true }

``delete-communities`` of a command is ``delete-all-communities`` here.
The keys of the neighbors and of the terms are the parameters of the
commands, with the same defaults, ``vrf`` of a neighbor is the name of a VRF
of the ``router`` section. The terms of a policy are numbered in their order.
``src/examples/config/bgp.yaml`` is a complete example, ``bgp-evpn.yaml``
one of EVPN and ``bgp-evpn-l3.yaml`` one of IP prefixes in it.

Showing the state
-----------------

``show bgp``
   The ASN and router ID of VRF 0 and of the VRFs which have their own ones,
   their confederation, and the number of peers and established sessions.

``show bgp neighbors``
   The peers with their type, ``ibgp``, ``ebgp`` or ``confed`` of another
   member AS of the confederation, the state of their session, the time since
   it came up or went down, the messages received and sent, the accepted routes
   and the ones which the limits refused, the negotiated families, if IPv4
   routes have IPv6 next hops (RFC 8950), and the last NOTIFICATION, received
   or sent.

``show bgp routes``
   The paths of each network with their attributes. The best one is marked
   with ``*``, a path is ``rejected`` by the import policy or ``unreachable``
   if its next hop is.

``show bgp received-routes <address>``, ``show bgp advertised-routes <address>``
   The routes of a peer as it sent them, before the import policy, and those it
   has from VPP, with the attributes it got.

``show bgp config``
   The configuration as the commands which make it. Keys are not shown, the
   command of a peer with one is a comment with ``secret <hidden>``.

``show bgp peer-groups``, ``show bgp listen-ranges``
   The peer groups and the number of their members, the prefixes whose
   connections are accepted, with the peers and the refused connections.

``show bgp aggregates``, ``show bgp route-targets``
   The aggregates with the number of the routes in them, the route targets of
   the VRFs with the number of imported paths.

``show bgp evpn routes``
   The EVPN routes and why each one is used or not, of a ``vni``, ``type``,
   ``mac``, ``ip``, ``prefix``, ``rd``, ``rt`` or ``neighbor`` if given.

``show bgp evpn rt-sets``
   The sets of route targets.

``show bgp evpn vnis``
   The VNIs, with their route distinguisher and route targets. The state of one
   of IP routing is ``no BVI`` if its bridge domain has none, or one in the VRF
   of another VNI.

``show bgp evpn macs``
   The MAC addresses of the VNIs, ``local`` ones with their port, ``remote``
   ones with their VTEP and tunnel, or with the port which is on the same
   Ethernet segment here.

``show bgp evpn tunnels``
   The VXLAN tunnels, with the number of addresses behind them and if frames
   are flooded to them. The interface is ``failed`` if it could not be
   created, which is tried again every second.

``show bgp evpn prefixes``
   The IP prefixes of the peers with their next hops in the FIB.

``show bgp evpn segments``
   The ports on Ethernet segments, if VPP is the designated forwarder there and
   the PEs of the segment. After them the segments which only other PEs have.

``show bgp limits``
   The number of routes, of each VNI too, of tunnels and of free MB of the main
   heap, with their limits and the number of refused routes. The memory is
   looked at every 5 seconds.

``show bgp update-groups``
   The update groups with their peers and the number of routes they were
   sent.

All of them but ``show bgp config`` take ``| json``.

Update groups
-------------

The established peers whose routes are the same are in one update group: the
peers of a VRF of the same type, iBGP, route reflector client or eBGP with
the same AS, with the same export policy, local address and negotiated
capabilities. The group keeps one Adj-RIB-Out, and encodes each UPDATE once
for all of its peers. A peer which comes up gets the routes of its group, a
peer whose export policy changes moves to another group, and gets the
difference.

So the routes of a group are the same for all of its peers, an eBGP peer is
not sent the routes whose AS path has its AS, which it would drop, and a
route reflector client gets its own routes back, which it drops by their
ORIGINATOR_ID.
