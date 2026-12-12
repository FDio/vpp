.. _config_yaml:

===========================
YAML startup configuration
===========================

VPP can be configured with a YAML file instead of the legacy startup config.
The file describes the settings of VPP, as the legacy startup config does, and
also its state:
interfaces with their addresses, routing, IPsec SAs and SPDs and more
are created once VPP has started, so a node can be brought up from a
single file without a separate CLI script.

A file ending with *.yaml* or *.yml* given with *-c* is a YAML config:

.. code-block:: console

    $ sudo /usr/bin/vpp -c /etc/vpp/config.yaml

Any other file is a legacy startup config, which is parsed as before. The two
are never mixed: with a YAML config the section arguments of the command line
and the sections of the legacy startup config are not accepted.

VPP creates no socket and no file which the config does not name. The CLI
socket (*cli.listen*), the API socket (*api.socket*), the stats socket
(*statistics.socket*) and the files of *process.pidfile* and *cli.log* exist
only if they are in the file. Without the API socket nothing can connect to
VPP with the API, so give the sockets which the tools of the node use.

The format
==========

The file is a strict subset of YAML 1.2: block and flow mappings and
sequences, plain, single and double quoted scalars and comments. Everything
else is rejected with an error, so the file is never read differently than a
full YAML parser reads it:

* anchors, aliases, tags, merge keys and directives,
* block scalars (*|* and *>*) and multi-line scalars,
* complex keys, multiple documents and duplicate keys,
* tabs outside of quoted scalars and comments.

Scalars have no type of their own, *true*, *10* and *null* are strings until
the key which they are the value of gives them a meaning. A value which is
not valid for its key is an error, which names the key and gives the line
and column of the value:

.. code-block:: console

    /etc/vpp/config.yaml: logging.default.level: line 4 column 12:
    'err' is not one of emerg, alert, crit, error, warn, notice, info, debug,
    disabled

Unknown keys are errors too, so a typo is not silently ignored.

Seeing which keys exist
=======================

VPP describes its own config, including the keys of the plugins which are
loaded:

.. code-block:: console

    vpp# show config schema
    vpp# show config schema api
    vpp# show config schema interfaces
    vpp# show config schema api no-help
    vpp# show config schema module bfd
    vpp# show config schema interfaces module bfd

The commands complete the names of sections with the tab key, and *no-help*
leaves out the help of the keys. *module* shows only what a module registers,
a library such as *vlib* or a plugin such as *bfd*, including the keys which it
adds to the sections of others. Large modules such as *vnet* are split into
smaller ones, *show config schema module* lists them. The schema can also be given as a JSON
Schema, which editors with a YAML language server use to complete and check the
file:

.. code-block:: console

    vpp# show config schema | json

.. code-block:: yaml

    # yaml-language-server: $schema=/path/to/vpp-config.schema.json

The config which VPP started with is shown by the command below. It shows the
keys which differ from their defaults, and *all* adds the keys which have
their default value:

.. code-block:: console

    vpp# show config on-startup
    vpp# show config on-startup all

All keys are optional unless the schema says *required*.

Sections
========

The sections are applied in the phases listed below, the order in the file is
not important.

Settings of VPP
---------------

These sections replace the sections of the legacy startup config. They are applied before
VPP starts to forward packets.

======================  =======================================================
Section                 Replaces
======================  =======================================================
*cli*                   *unix*: *cli-listen*, *cli-prompt*, *cli-line-mode*,
                        *cli-no-banner*, *cli-no-pager*,
                        *cli-pager-buffer-limit*, *cli-history-limit*,
                        *nocolor*, *log* and *exec*
                        (also *startup-config*).
*process*               *unix*: *interactive*, *nodaemon*, *nosyslog*, *pidfile*, *gid*,
                        *runtime-dir*, *config-dir*, *use-current-dir*,
                        *coredump-size* and *full-coredump*.
*memory*                *memory* and *physmem*, and *memory-trace* of *vlib*.
*threads*               *cpu*.
*buffers*               *buffers*.
*statistics*            *statseg*.
*logging*               *logging*.
*plugins*               *plugins*, and *plugin_path*.
*event-logger*          *elog-events* and *elog-post-mortem-dump* of *vlib*.
*api*                   *api-segment* (as *memory-size*), *socksvr* (as *socket*),
                        *api-trace* (as *trace*) and *api-queue* (as
                        *queue*).
*crypto.engines*        *crypto-engines*.
*crypto.sw-scheduler*   *crypto_sw_scheduler*.
*ipsec*                 *ipsec*.
======================  =======================================================

Two things are different from the legacy startup config. Switches are written with the
setting which is wanted, e.g. *process: { mode: foreground }* instead of
*nodaemon*, and things which were given as repeated keywords are mappings
keyed by their names:

.. code-block:: yaml

    threads:
      main: { cpu: 1 }              # main-core 1
      workers: { cpus: 7,3,5-8 }    # corelist-workers, the workers keep the order

    buffers:
      per-numa: { default: 32768, 0: 65536 }  # buffers-per-numa 32768, numa 0 { buffers 65536 }

    logging:
      class:
        interface: { level: debug }  # class interface { level debug }

    plugins:
      default: disable
      plugin:
        ikev2: { enable: true }   # ikev2_plugin.so

*process: { mode: ... }* sets how VPP runs. *interactive*, the default, keeps VPP in the
foreground with its CLI on the terminal. *foreground* does not read a CLI from the terminal,
as a service manager wants it, and *daemon* runs VPP in the background.

Sizes are written with a unit, e.g. *size: 2G* of *main-heap* or *size: 64M* of *statistics*.
Page sizes are *4K*, *2M*, *1G*, *default* or *default-hugepage*.

*memory.main-heap* sets up the heap which most of the memory of VPP is allocated from:

.. code-block:: yaml

    memory:
      main-heap:
        size: 4G
        page-size: default            # or a hugepage size
        thread-cache: true
        return-pages: true
        transparent-hugepages: true
        populate: false
        intercept-malloc: true
        trace: false

========================  =====================================================
Key                       Meaning
========================  =====================================================
*size*                    size of the heap, 1G by default
*page-size*               page size of the heap. With hugepages the heap
                          neither returns pages nor collapses them, whatever
                          the two keys below say.
*thread-cache*            each thread keeps free objects, so that the common
                          allocation and free take no lock. Without it each
                          one takes the lock of its NUMA node.
*return-pages*            pages of memory which is freed and not needed again
                          go back to the kernel. Without it the memory VPP
                          uses never shrinks, and no page is faulted in twice.
*transparent-hugepages*   densely used memory is collapsed to transparent
                          hugepages by the main thread while the heap grows
*populate*                all pages of the heap are faulted in when VPP
                          starts, so it uses the whole *size* from the start.
                          With *return-pages: false* no page of the heap is
                          faulted in later. Needs Linux 5.14.
*intercept-malloc*        *malloc* and *free* of the C library, as used by
                          libraries, allocate from the main heap. The command
                          line option *--no-alloc-intercept* also turns it
                          off.
*trace*                   trace the allocations, see *show memory-trace*
========================  =====================================================

A setup which does no system call and takes no page fault for heap memory after startup is
either a heap on hugepages, or *return-pages: false* with *transparent-hugepages: false* and
*populate: true*.

*threads.main.cpu* also decides if the threads are pinned. With it, the main thread runs on
that CPU and the workers on the CPUs of *workers.cpus*, or on the first free CPUs for
*workers.count*. Without it, no thread is pinned and all run on the CPUs VPP was started with.
*workers.cpus*, *workers.skip-cpus* and *relative* need *main.cpu*. The legacy *cpu* section
pins the main thread to the CPU it starts on when *main-core* is not given.

The memory and the main core are read before the main heap is created.
An error in them stops VPP with a message.

Settings of the features
------------------------

The other sections belong to features, e.g. *bfd* or *ikev2*. The sections of the plugins
are only known if the plugin is loaded. Their keys are in *show config schema*.

State
-----

The sections below create and configure objects. They are applied once the
main loop runs, in this order:

1. the tables of *router*, the SAs and SPDs of *ipsec* and the instances of
   *snort*,
2. *interfaces*, with their addresses, and the objects bound to them,
3. *ikev2*, then the routes and the rest of *router*.

Commands of *cli: { exec: ... }* run after all of them are applied. If a section
cannot be applied, the error is logged, see *show logging*, and the other
sections are applied.

interfaces
~~~~~~~~~~

Interfaces are keyed by their names. An entry with a *type* creates the
interface, and the key is its name. An entry without a *type* configures an
interface which exists already, e.g. a hardware interface of a driver which
was created by the config earlier or by the plugin.

.. code-block:: yaml

    interfaces:
      lo0:
        type: loopback
        state: up
        ip4: { address: 10.0.0.1/32 }
        ip6: { address: 2001:db8::1/128, mtu: 1280 }

The settings of a type are given under a key named after the type, next to the
keys which all interfaces have:

================================  ============================================================
Key                               Meaning
================================  ============================================================
*type*                            Type to create, see *show config schema interfaces*.
*state*                           *up* or *down*.
*mode*                            *l3*, or *l2* for the members of a bridge or an xconnect.
*ethernet*                        MAC *address* of the interface, *sec-addrs*, a
                                  list of MAC addresses received in addition to it,
                                  *promiscuous* to receive packets of any destination MAC
                                  address, and *max-frame-size*, the largest frame including
                                  the L2 header, as 802.3 knows it, if the driver can set
                                  it. Not for sub-interfaces.
*link-speed*                      Speed of the link, e.g. *100M*, *2.5G* or *10G*, if the
                                  driver can set it.
*tag*                             Free text which is shown with the interface.
*vrf*                             Table which the interface is bound to, by its name in *router.vrfs*, or
                                  *default*. It is applied before the addresses.
*ip4*, *ip6*                      *address*, the primary address with its prefix length,
                                  *sec-addrs*, a list of more addresses, and *mtu* of the
                                  protocol, up to the frame size minus the L2 header. *ip4*
                                  also has *proxy-arp*, which answers ARP requests for the
                                  ranges of *router.ip4*, and *directed-broadcast*, which
                                  forwards IP directed broadcasts. *ip6* also has *nd-proxy*,
                                  IPv6 addresses for which the interface answers neighbor
                                  solicitations, *link-local*, the link-local address instead
                                  of one derived from the MAC address, *router-advertisements*,
                                  which makes VPP send them with the flags, the intervals, the
                                  *lifetime* of the default router and the *prefixes* it
                                  advertises, and *autoconfig*, which configures addresses from
                                  the advertisements of the link, and with *default-route* a
                                  default route to their routers. They are in the module *ip6*.
*unnumbered*                      Interface whose addresses are used.
*mpls*                            *enable* accepts and forwards MPLS, needs the table 0 of
                                  *router.mpls*, and *mtu* of MPLS.
*urpf*                            Reverse path check, *rx* and *tx* of *ip4* and
                                  *ip6*: *strict*, *loose* or *off*.
================================  ============================================================

Features which attach to interfaces add keys of their own. The keys of a type are
under a key of the same name, e.g. *device: { id: pci/0000:01:00.0, port: 0 }*,
where *id* is a key of the devices of the driver (e.g. *devices*). The ports of
the devices are the interfaces of this type, see *show config schema*.
Sub-interfaces are named *<parent>.<id>*.

An interface has *mode* *l3*, unless it is set to *l2* for the interfaces which the
bridges of *bridges* and the cross-connects of *xconnects* forward the Ethernet
frames of. Keys which are for interfaces in L3 mode, e.g. *ip4*, are refused on an
interface with mode *l2*, and the other way round. Keys of modules declare their
mode, a key which does not is accepted on every interface. The routed port of a
bridge is an interface of type *bvi*.

router
~~~~~~

*router* has the routing of the node. *ip4* and *ip6* are the tables of the
default VRF, which always exists, *vrfs* are the other VRFs keyed by their
names, each with a *table-id*, an IPv4 and an IPv6 table, and *mpls* has the
MPLS tables and routes. Interfaces and routes refer to a VRF by its name,
*default* is the default VRF. Routes are added by routing protocols, which are keys of
*ip4* and *ip6* next to each other. *static* is the first, a protocol which
a plugin adds, e.g. OSPF, is given the same way:

.. code-block:: yaml

    router:
      ip4:
        static:
          0.0.0.0/0: { via: 192.168.1.254 }
      vrfs:
        customer-a:
          table-id: 10
          ip4:
            static:
              10.200.0.0/16: { via: 10.100.0.2, interface: eth0.100 }
              0.0.0.0/0: { via: 192.168.1.254, via-vrf: default }

A static route is keyed by its prefix and given with a next hop (*via*), an
interface or both, and *via-vrf* looks the next hop up in another VRF.
*weight* and *labels* (MPLS labels to push) belong to the path, *paths* gives
several, and *action* (*drop*, *unreachable*, *prohibit* or *local*) replaces
the next hop. *local-label* gives the MPLS label which resolves to the route.

*multicast* of *ip4* and *ip6* is a list of multicast routes, each with a *group*,
an address or a prefix, and optionally a *source* for a route of a single source.
*accept-from* are the interfaces which the packets are accepted from, the RPF check,
*forward-to* the interfaces they are replicated to, *local* also delivers them to
VPP and *rpf-id* is the RPF id of the route.
*preference* of a path makes the paths with the lowest value the ones which are
used, the others take over when they are unresolved, e.g. a floating static
route. *lookup-vrf* continues the lookup in the table of another VRF instead of
giving a next hop, to leak the routes of the VRF, and *resolve* (*host* or
*attached*) resolves the next hop address with a host route or an attached
prefix.

The tables have settings of their own: *flow-hash* gives the fields hashed to
select a path, and *proxy-arp* of *ip4* the IPv4 ranges answered by the
interfaces with *proxy-arp: true* in their *ip4*.

.. code-block:: yaml

    router:
      ip4:
        flow-hash: [src, dst, proto]
        proxy-arp: [10.0.0.100-10.0.0.110]
      ip6:
        flow-hash: [src, dst, flowlabel]

*mpls* has *tables*, keyed by their ids, and *static* routes keyed by the
incoming labels, which have the keys of a path and *eos*, and need a next hop.
The MPLS table 0 is created when an interface or a route needs it.

*neighbors* gives the *limit*, *age* in minutes and *recycle* of the ARP table
(*ip4*) and the IPv6 neighbor table (*ip6*), and the *static* entries of both.

.. code-block:: yaml

    router:
      mpls:
        static:
          600: { via: 10.0.0.2, interface: lo0, labels: [700] }
      neighbors:
        ip4: { limit: 10000 }
        static:
          - { ip: 10.0.0.2, mac-address: 02:fe:00:00:00:02, interface: lo0 }

*ip6-dad* turns on the duplicate address detection of the IPv6 addresses of the
interfaces, with the number of *transmits* and the *delay* between them in seconds.

Restrictions
============

* The config is applied once when VPP starts. A change of the file needs a
  restart, there is no reload.
* Sections of the legacy startup config which have no YAML counterpart yet are rejected
  with an error such as *'unix' is a section of a legacy config, its
  settings are in cli, process*. The error names the sections which replace
  it, or says that the section cannot be given in a YAML config yet.
