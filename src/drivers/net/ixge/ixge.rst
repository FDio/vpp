.. _drv_ixge:

=====================================================
Intel 10 Gigabit Ethernet (ixge) native driver
=====================================================

Overview
========

The ``ixge`` driver is a native VPP driver for Intel 10 Gigabit Ethernet
controllers. The driver programs the controller directly and manages the PHY
(X550) or the SFP+ module (82599).

The driver is built on the :ref:`dev_framework`. It registers on the ``pci``
bus under the name ``ixge`` and creates one Ethernet port (port ``0``) per
PCI function.

Supported devices
=================

The driver attaches to PCI vendor ``8086`` and the following device ids:

======== ======================================== ===========
PCI id   Description                              Max speed
======== ======================================== ===========
``10fb`` Intel 82599ES 10 Gigabit SFI/SFP+        10 Gbit/s
``1563`` Intel Ethernet Controller X550-T2        10 Gbit/s
======== ======================================== ===========

Prerequisites
=============

* The device bound to ``vfio-pci``, which needs the IOMMU enabled in the kernel
  and the module loaded (``modprobe vfio-pci``). VPP binds it when the device
  has ``bind: vfio-pci`` in the YAML configuration (see below).

* When the device shares its IOMMU group with devices which can not be given to
  VPP, ``bind: uio_pci_generic`` can be used instead. The device then uses
  physical addresses and can access all of the system memory.

* VPP packet buffers with a data size of at least 1024 bytes
  (``rx buffer data size ... is too small (min 1024)`` otherwise).

Configuration
=============

Sample YAML startup configuration:

.. code-block:: yaml

   devices:
     pci/0000:03:00.0:
       bind: vfio-pci
       driver: ixge
       ports:
         0: { num-rx-queues: 2, num-tx-queues: 2 }
   interfaces:
     xge0:
       type: device
       device: { id: pci/0000:03:00.0, port: 0 }
       state: up
       ip4: { address: 192.0.2.1/24 }

At runtime:

.. code-block:: text

   vpp# device attach pci/0000:03:00.0 driver ixge
   vpp# device create-interface pci/0000:03:00.0 port 0 name xge0
   vpp# set interface state xge0 up

The generic ``dev`` and ``port`` options are described in
:ref:`dev_framework`.

Arguments
=========

The driver defines no driver, device or port arguments.

Queue limits:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Item
     - Value
   * - RX queues
     - up to 64 on X550, up to 16 on 82599
   * - TX queues
     - up to 64
   * - RX and TX queue size
     - 512 to 4096 descriptors, power of two, default 1024
   * - Maximum frame size
     - 9728 bytes (including FCS)

Supported features
==================

* **Link state and speed** polled every second while the port is started. X550
  negotiates 100 Mbit/s, 1 Gbit/s and 10 Gbit/s. A single speed can
  be selected at runtime (``set interface link-speed <interface>
  <speed-kbps>``), 2.5 and 5 Gbit/s are advertised only when selected this way.
  82599 supports 10 Gbit/s only.
* **SFP+ modules** (82599): passive and active limiting direct attach cables,
  10GBASE-SR and 10GBASE-LR modules. The module is identified when the port is
  started and when it is replaced.
* **Link down on stop.** The PHY (X550) or the transmitter (82599) is turned off
  when the port is stopped, so the link partner sees the link go down.
* **RX offloads**: IPv4 header checksum and L4 (TCP/UDP) checksum.
* **TX offloads**: IPv4, TCP and UDP checksum and TCP segmentation offload
  (TSO).
* **RSS** with a 40 byte hash key and a 128 entry lookup table, which can be
  changed at runtime (``set interface rss``). The key and the table must have
  exactly these sizes. See :ref:`dev_rss`.
* **MAC filtering**: the primary MAC address can be changed at runtime, up to
  127 additional unicast addresses are supported, promiscuous mode is supported
  and all multicast is received.
* **MTU**: the maximum frame size can be changed while the port is stopped.
* **Buffer chaining**: chained buffers are received and transmitted, a TX
  packet which needs more descriptors than allowed is dropped and counted.
* **Statistics**: hardware counters are read every three seconds. The hardware
  has 16 sets of queue counters, so counters of individual queues are available
  only when the port has at most 16 queues in that direction.

Not supported:

* Interrupt mode, RX queues are always polled.
* UDP segmentation offload.
* Secondary interfaces and flow offload.
* Flow control.

Counters
========

Interface and device counters come from the hardware statistics registers
(``show device counters``). The nodes have these error counters (``show
errors``):

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Counter
     - Meaning
   * - ``no free tx slots``
     - TX ring full, packets dropped
   * - ``buffer chain too long``
     - the packet needs more descriptors than allowed, packet dropped
   * - ``buffer allocation failed``
     - the RX ring could not be refilled
   * - ``receive descriptor error``
     - the hardware flagged an error in an RX descriptor, packet dropped

Frames above the maximum frame size are dropped by the hardware and counted as
``oversize``.

Caveats
=======

* The device must not be in use by the Linux ``ixgbe`` driver while VPP uses it.
* A port stays down until the interface is set up. When the management firmware
  uses the PHY it can not be powered down, the driver then logs a warning and
  the link stays up.
* 82599 reports a wrong L4 checksum for UDP packets without a checksum. Packets
  with such a report are verified in software.

Debugging
=========

* ``show device <device-id>`` shows the port and queue state.
* ``show device zero-counters <device-id>`` shows all counters.
* Raise the log level to trace the PHY and reset sequence:

  .. code-block:: yaml

     logging:
       class:
         ixge: { level: debug }
         dev: { level: debug }

* Packets are traced with ``trace add <interface-name>-rx 10``.
