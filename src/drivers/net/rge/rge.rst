.. _drv_rge:

==========================================================
Realtek 2.5/5/10 Gigabit Ethernet (rge) native driver
==========================================================

Overview
========

The ``rge`` driver is a native VPP driver for the Realtek RTL8125 (2.5 Gbit/s),
RTL8126 (5 Gbit/s) and RTL8127 (10 Gbit/s) Ethernet controllers. It is built on
the :ref:`dev_framework`, registers on the ``pci`` bus under the name ``rge``
and creates one Ethernet port (port ``0``) per PCI function.

Supported devices
=================

======== ========================== ==========
PCI id   Chip                       Max speed
======== ========================== ==========
``8125`` RTL8125A/B/BP/D/CP/K       2.5 Gbit/s
``8126`` RTL8126A                   5 Gbit/s
``8127`` RTL8127A                   10 Gbit/s
``0e10`` RTL8127A                   10 Gbit/s
======== ========================== ==========

The chip revision is read from the device; unknown revisions are rejected.
RTL8168 and other 1 Gbit/s parts are not supported.

Requirements
============

* the device bound to ``vfio-pci``
* DMA memory below 1 TiB: the chip drives only 40 DMA address bits and the
  driver refuses devices whose buffer memory lies above that. On platforms where
  the kernel places VPP DMA memory high (for example aarch64), set the base
  address explicitly (``memory.dma.base-addr``, see the example below).

Configuration
=============

Sample YAML startup configuration:

.. code-block:: yaml

   memory:
     dma: { base-addr: 0x1000000000 }
   devices:
     pci/0000:01:00.0:
       driver: rge
       ports:
         0: { rx-queue-size: 1024, tx-queue-size: 1024 }
   interfaces:
     eth0:
       type: device
       device: { id: pci/0000:01:00.0, port: 0 }
       state: up
       ip4: { address: 192.0.2.1/24 }

At runtime:

.. code-block:: text

   vpp# device attach pci/0000:01:00.0 driver rge
   vpp# device create-interface pci/0000:01:00.0 port 0 name eth0
   vpp# set interface state eth0 up

PHY firmware
============

Like the Linux driver, ``rge`` loads the PHY firmware of the chip from the
linux-firmware package at runtime (``/lib/firmware/rtl_nic/<chip>.fw``, or the
``.fw.zst`` compressed file) and applies it every time the port is started.
VPP does not ship the firmware. When no file is found the driver logs a warning
and the PHY keeps the firmware which a previous driver loaded, if any.
``show device`` shows the loaded version.

Device arguments
================

``firmware_dir``
   Directory with the firmware files instead of ``/lib/firmware/rtl_nic``:

   .. code-block:: yaml

      devices:
        pci/0000:01:00.0:
          driver: rge
          args: 'firmware_dir="/opt/firmware/rtl_nic"'

``no_hw_fcs_strip`` (boolean, default off)
   Remove the FCS in software also on chips which can strip it in hardware
   (all but RTL8125A and RTL8125B), for testing the software path:
   ``args: 'no_hw_fcs_strip=true'``.

Features
========

* RTL8126A and RTL8127A: up to 4 RX queues with RSS (``toeplitz``; IPv4 and
  IPv6, 2-tuple or 4-tuple for TCP and UDP; key and 128 entry lookup table can
  be changed at runtime), up to 2 TX queues
* RTL8125: one RX and one TX queue
* RX checksum offload (IPv4 header, TCP and UDP over IPv4 and IPv6)
* TX checksum offload (IPv4 header, TCP and UDP over IPv4 and IPv6) and TCP
  segmentation offload (IPv4 and IPv6, MSS up to 2047)
* polling and interrupt mode (one MSI-X vector per RX queue)
* jumbo frames, received into buffer chains
* link speed selection (advertised speeds), promiscuous mode
* hardware statistics from the tally counter block

Limitations
===========

* DASH (out-of-band management) is not supported
* the RTL8127 SFP+ (RTL8127ATF) variant is not supported
