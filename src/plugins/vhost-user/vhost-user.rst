.. _vhost_user_plugin:

Vhost-user
==========

The vhost-user plugin connects VPP to virtual machines and containers which
use virtio network devices. VPP is the backend of the virtio device: it reads
and writes the virtqueues in the memory of the guest directly, and talks to
the hypervisor over a unix socket using the vhost-user protocol. The guest
sees a normal virtio-net device, and needs no special driver.

The plugin is only available on Linux, the library is
``vhost_user_plugin.so``.

Supported features
------------------

* split and packed virtqueues (``packed``)
* multiple queues
* indirect descriptors and mergeable receive buffers
* GSO and checksum offload (``gso``)
* event index notification suppression (``event-idx``)
* in-order use of the buffers (``in-order``)
* interrupt and polling mode per queue
* reconnect, when VPP or the hypervisor restarts, see `Server and client`_
* dirty page logging for live migration of the guest
* up to 128 memory regions, so guests to which memory is added while they run work

Quick start
-----------

Create the interface with VPP as the server of the socket, bring it up and
give it an address:

.. code-block:: console

   vpp# create vhost-user socket /var/run/vpp/vhost0.sock server gso
   vhost-user0
   vpp# set interface state vhost-user0 up
   vpp# set interface ip address vhost-user0 10.0.0.1/24

Then start QEMU with a vhost-user netdev on the same socket. The memory of the
guest must be shared, VPP maps it into its own address space:

.. code-block:: console

   $ qemu-system-x86_64 ... \
       -object memory-backend-memfd,id=mem,size=4G,share=on \
       -numa node,memdev=mem -m 4G \
       -chardev socket,id=c0,path=/var/run/vpp/vhost0.sock \
       -netdev type=vhost-user,id=n0,chardev=c0 \
       -device virtio-net-pci,netdev=n0

With libvirt the same is a ``vhostuser`` interface and shared memory:

.. code-block:: xml

   <memoryBacking>
     <access mode='shared'/>
   </memoryBacking>
   ...
   <interface type='vhostuser'>
     <source type='unix' path='/var/run/vpp/vhost0.sock' mode='client'/>
     <model type='virtio'/>
   </interface>

When VPP is the server of the socket, libvirt is the client, as above.

Server and client
-----------------

One side of the socket creates it and listens, the other side connects.

``server``
   VPP creates the socket and the hypervisor connects to it. The guest can
   be restarted without touching the interface in VPP.

without ``server``
   VPP connects to the socket which the hypervisor created, and retries
   every few seconds until it exists. VPP can be restarted without
   restarting the guest, the guest reconnects when the interface is
   created again. This works for split virtqueues. After a restart VPP
   does not know where a packed virtqueue was, and the hypervisor cannot
   tell it, so a guest which uses ``packed`` has to be restarted as well.

If SELinux is enabled, the socket has to be in ``/var/run/vpp/``.

Configuration
-------------

The optional ``vhost-user`` section of the startup configuration sets the
global parameters:

.. code-block:: text

   vhost-user {
     coalesce-frames 32
     coalesce-time 0.001
     dont-dump-memory
   }

``coalesce-frames``
   Number of frames after which the guest is notified about the packets
   VPP has sent to it. The default is 32.

``coalesce-time``
   Time in seconds after which the guest is notified, even if the number of
   frames was not reached. The default is 0.001.

``dont-dump-memory``
   Do not include the memory of the guests in the core dump of VPP.

CLI
---

``create vhost-user socket <filename> [server] [gso] [packed] [event-idx] [in-order] [distribute-tx-placement | full-tx-placement] [hwaddr <mac>] [feature-mask <hex>] [name <name> | renumber <n>]``
   Creates the interface, which is named ``vhost-user<n>``, and prints the
   name.

   ``socket``
      File name of the unix socket.

   ``server``
      VPP is the server of the socket.

   ``gso``
      Offer GSO and checksum offload to the guest.

   ``packed``
      Offer the packed virtqueue to the guest.

   ``event-idx``
      Offer event index notification suppression to the guest.

   ``in-order``
      Offer the guest to use the buffers in order, VPP does use them in
      order. A guest driver which supports it can then use a faster path,
      QEMU needs ``in_order=on`` on the virtio device for it.

   ``distribute-tx-placement``
      Distribute the workers evenly over the receive queues of the guest, see
      `Queues and threads`_.

   ``full-tx-placement``
      Place all workers on all receive queues of the guest, see
      `Queues and threads`_. It cannot be used together with
      ``distribute-tx-placement``.

   ``hwaddr``
      MAC address of the interface, by default one is generated.

   ``feature-mask``
      The virtio features to offer, by default all supported features. This
      is for debugging, do not use it otherwise.

   ``name``
      The name of the interface, instead of ``vhost-user<n>``. A name which
      is used by another interface is refused.

   ``renumber``
      The number ``<n>`` in the name of the interface. The default is the
      first free one. It cannot be used together with ``name``.

``delete vhost-user <interface>|sw_if_index <n>``
   Deletes the interface. The socket file is not deleted.

``show vhost-user [<interface> ...] [descriptors] [verbose]``
   Without arguments, a table with one line per interface: the state
   (``disconnected``, ``connected`` or ``ready``, when the guest has set up
   the virtqueues), the number of queues, the memory regions, the negotiated
   features and the socket.

   With an interface, or with ``descriptors`` or ``verbose``, the details:
   the negotiated features, the placement of the queues on the threads, the
   memory regions of the guest and the state of every virtqueue.
   ``descriptors`` adds the descriptor tables of the virtqueues, and
   ``verbose`` also their indirect entries.

   Every virtqueue has counters: the ``packets`` it carried, the ``drops``
   of packets VPP could not put in it, the ``kicks`` VPP read from the guest
   and the ``calls`` VPP sent to it. In polling mode the guest does not need
   to kick, so ``kicks`` stays low.

   The output can be filtered, ``show vhost-user | json`` gives the summary
   as JSON.

.. code-block:: console

   vpp# show vhost-user
   interface   idx type   state queues regions features socket
   vhost-user0 1   server ready 1      3       gso      /var/run/vpp/vhost0.sock

The usual interface commands apply, for example ``show interface``,
``show hardware-interfaces`` and ``set interface rx-mode``.

Queues and threads
------------------

A guest with ``n`` queues pairs gets ``n`` receive and ``n`` transmit queues
in VPP. The receive queues are polled by the worker threads like the queues
of any other interface, ``show vhost-user <interface>`` and
``show interface rx-placement`` show where, and ``set interface rx-placement``
moves them. A queue can also be put in interrupt mode with
``set interface rx-mode <interface> queue <n> interrupt``, then VPP wakes up
when the guest kicks the queue.

Every thread needs a transmit queue, a receive queue of the guest, for the
packets it sends to the guest. There are three ways to place the threads on the
queues.

With ``default`` thread ``i`` uses queue ``i`` modulo the number of queues.
When the number of workers is not a multiple of the number of queues some
queues are shared by more workers than others, and with fewer workers than
queues some are not used at all, so the processors of the guest are not loaded
equally.

With ``distributed`` the workers are spread so that all queues get the same
load, if the default placement does not already come close to it. A worker can
then use more than one queue, it selects the queue by the hash of the flow.

With ``full`` all workers use all queues. The flows of every worker are spread
over all queues, but every queue is then shared by all workers, which take its
lock for each frame they send.

For example with 3 workers and 2 queues:

===== ============== ==================== ========================
Queue default        distributed          full
===== ============== ==================== ========================
0     main, worker 2 main, worker 2 and 3 main, worker 1, 2 and 3
1     worker 1 and 3 worker 1 and 3       worker 1, 2 and 3
===== ============== ==================== ========================

The placement of an existing interface can be changed at any time:

.. code-block:: console

   vpp# set interface tx-queue vhost-user0 balance distributed
   vpp# set interface tx-queue vhost-user0 balance full
   vpp# set interface tx-queue vhost-user0 balance default

The choice is kept for the life of the interface. It is applied to the queues
which are active each time the guest changes them, reconnects or resets.
``set interface tx-queue <interface> queue <n> threads <list>`` places the
threads of one queue by hand, until the next such change.

Use case: a virtual machine connected to VPP
--------------------------------------------

A virtual machine on the same host as VPP is connected to VPP, VPP routes
its traffic. The VM has the address ``10.0.0.2/24``, VPP ``10.0.0.1/24`` on
the interface of the VM.

Create the interface in VPP, with GSO so the guest can use large segments,
and check that it waits for the hypervisor:

.. code-block:: console

   vpp# create vhost-user socket /var/run/vpp/vhost0.sock server gso
   vhost-user0
   vpp# set interface state vhost-user0 up
   vpp# set interface ip address vhost-user0 10.0.0.1/24
   vpp# show vhost-user
   interface   idx type   state        queues regions features socket
   vhost-user0 1   server disconnected 1      0                /var/run/vpp/vhost0.sock

Start the VM as shown in the `Quick start`_. When the guest has loaded its
virtio driver the state changes to ``ready``, and the guest has its memory
mapped by VPP:

.. code-block:: console

   vpp# show vhost-user
   interface   idx type   state queues regions features socket
   vhost-user0 1   server ready 1      3       gso      /var/run/vpp/vhost0.sock

Configure the interface in the guest, here with the kernel network stack, the
name of the interface depends on the guest:

.. code-block:: console

   guest# ip link set eth0 up
   guest# ip addr add 10.0.0.2/24 dev eth0
   guest# ping -c 3 10.0.0.1

Traffic from VPP to the guest works the same way. The first packet may be lost
while the neighbors are resolved:

.. code-block:: console

   vpp# ping 10.0.0.2 repeat 3
   Statistics: 3 sent, 2 received, 33% packet loss

To reach other networks, add a route to them in the guest with ``10.0.0.1``
as the gateway, and VPP forwards the packets as it does for any interface.
The same setup works when the guest runs VPP or a DPDK application, they
only need a virtio-net device. To use several queues, start QEMU with
``queues=<n>`` on the netdev and ``mq=on`` on the device, and enable the queues
in the guest, for example with ``ethtool -L eth0 combined <n>``.

Troubleshooting
---------------

The interface stays ``disconnected``
   The hypervisor has not connected to the socket. Check that the path in
   both configurations is the same, and that the user running VPP and the
   hypervisor are allowed to access the socket.

The interface is ``connected`` but not ``ready``
   The guest has not enabled the virtio device yet, the driver in the guest
   has to be loaded and the interface up. With ``show vhost-user <interface>``
   check that the memory regions and the virtqueues are there.

No memory regions, or the guest is not reachable
   The memory of the guest has to be shared with VPP: ``share=on`` of the
   QEMU memory backend, or ``<access mode='shared'/>`` in libvirt.

Packets are dropped
   ``show errors`` has the reasons, in the counters of the ``vhost-user``
   nodes. Frequent ones are no available buffers in the guest, an interface
   which is not ready or down, and malformed descriptors or headers sent by
   the guest.

API
---

The messages of the plugin are in ``vhost_user.api``:
``create_vhost_user_if_v2``, ``modify_vhost_user_if_v2``,
``delete_vhost_user_if``, and ``sw_interface_vhost_user_dump`` which returns
``sw_interface_vhost_user_details``. ``create_vhost_user_if_v3`` adds
``tx_placement``, and ``vhost_user_rebalance_tx_queues`` changes it on an
existing interface; both are in progress and may still change. The older
``create_vhost_user_if`` and ``modify_vhost_user_if`` remain for compatibility.

Testing
-------

``src/scripts/test-vm`` starts QEMU guests which can be connected to VPP
with a vhost-user socket, and the guest can run VPP, the kernel network stack
or a DPDK application against the plugin. See ``src/scripts/test-vm.rst``.
The unit tests are in ``test/asf/test_vhost.py``.
