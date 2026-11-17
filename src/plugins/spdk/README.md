# SPDK NVMe/TCP target plugin

This Linux plugin embeds SPDK in the VPP process and provides an SPDK socket
backend named `vpp`, implemented with built-in HostStack sessions. SPDK parses
NVMe/TCP and handles bdev requests; VPP owns TCP, its timers and session FIFOs.
Listeners using this backend do not use Linux TCP sockets or VCL.

## Build

The default VPP build does not download or compile SPDK and does not build this
plugin. Install VPP's normal build dependencies with `make install-dep`.
SPDK-specific prerequisites are installed separately and are not added to
VPP's default dependency lists. On Debian/Ubuntu:

```sh
sudo apt-get install libaio-dev uuid-dev python3-tabulate python3-jinja2
```

On Fedora/RHEL, install `libaio-devel`, `libuuid-devel`, `python3-tabulate`,
`python3-jinja2` and `gcc-c++`. When building with Clang, also install the C++
development headers matching its selected GCC toolchain (for example,
`libstdc++-14-dev` for GCC 14 on Debian/Ubuntu). SPDK uses these headers even
though its standalone applications are disabled.

Build the optional dependency and enable the plugin explicitly:

```sh
make install-opt-deps VPP_WITH_SPDK=y
make build VPP_EXTRA_CMAKE_ARGS=-DVPP_BUILD_SPDK_PLUGIN=ON
```

`VPP_WITH_SPDK=y` selects the SPDK package in `build/optional` only. It does
not enable the plugin; the existing `VPP_EXTRA_CMAKE_ARGS` mechanism passes
the explicit CMake option without adding SPDK-specific build glue.

`build/optional/packages/spdk.mk` pins an upstream SPDK v27.01-pre snapshot by
full commit and archive SHA256. No downstream SPDK patches are applied. ISA-L,
DPDK, RDMA and VFIO-user dependencies are disabled; VPP supplies the SPDK
environment implementation in `spdk_vpp_env.c`. This is independent of the NIC
driver selected by VPP, including whether VPP itself uses DPDK.

For a direct CMake build, first build/install the optional SPDK package, then
pass `-DVPP_BUILD_SPDK_PLUGIN=ON` and include its installation prefix in
`CMAKE_PREFIX_PATH`. An explicitly enabled plugin fails configuration when its
dependencies cannot be found instead of silently disabling itself.

## Scheduling and ownership

The integration uses public `spdk_thread_lib_init_ext()` and `spdk_thread_poll()`
APIs. SPDK lightweight threads are polled from VPP input nodes; no dedicated
SPDK reactor pthread is added. Data sockets and their SPDK poll groups must run
on the VPP worker that owns the underlying session. Per-worker queues handle
normal I/O; listener and cross-worker notifications retain synchronization.

The default reactor mask uses all VPP workers, or the main thread when no
workers exist. An explicit mask must contain exactly those dataplane CPUs.
`show spdk` displays their mapping and basic socket/polling counters.

## Start and configure

Enable sessions and the plugin in the VPP startup configuration, for example:

```text
session { enable }
plugins { plugin spdk_plugin.so { enable } }
```

Start SPDK and configure a software-backed namespace through its standard RPC
interface. The example requires a VPP interface reachable at `192.0.2.2`:

```text
spdk app start name vpp_spdk rpc /run/vpp/spdk.sock no-pci
show spdk
```

```sh
rpc.py -s /run/vpp/spdk.sock bdev_malloc_create 128 4096 -b Malloc0
rpc.py -s /run/vpp/spdk.sock nvmf_create_transport -t TCP
rpc.py -s /run/vpp/spdk.sock nvmf_create_subsystem nqn.2026-10.io.vpp:example -a
rpc.py -s /run/vpp/spdk.sock nvmf_subsystem_add_ns nqn.2026-10.io.vpp:example Malloc0
rpc.py -s /run/vpp/spdk.sock nvmf_subsystem_add_listener nqn.2026-10.io.vpp:example \
  -t tcp -a 192.0.2.2 -s 4420 -S vpp
```

The plugin selects `vpp` as the default socket implementation. Set `-S vpp`
explicitly on listeners so a configuration mistake cannot select POSIX TCP.
The allow-any-host example is for an isolated test network, not a production
authorization policy. Stop initiator I/O and disconnect controllers before:

```text
spdk app stop
```

## Supported scope

- Standard copied RX and TX using upstream SPDK and existing VPP session APIs.
- Malloc and Null bdevs, plus AIO over a Linux block device with `no-pci`.
  AIO uses the kernel NVMe driver, if the block device is an NVMe namespace.
- Native PCIe NVMe over VFIO with an explicitly named controller BDF, as
  described below. This does not depend on VPP's choice of NIC driver.
- Busy polling, not interrupt/eventfd-driven operation.
- Plain TCP only. TLS/kTLS/PSK socket options are rejected, not silently
  interpreted as an unencrypted connection.
- No FIFO reservations, `c2h_direct_sock`, deferred RX buffers, `recv_next`
  zero-copy backend, or TX-vlib-buffer prototype. These remain separate work.
- No changes to TCP, FIFO layout, NIC drivers or VPP's DPDK dependency.

SPDK and its modules share the VPP process and failure domain. A fault in an
embedded module can terminate VPP. The environment implementation, scheduling
and shutdown behavior need review before production use. Throughput tests on
a Null bdev are not a substitute for payload-integrity tests on a Malloc bdev.

## Experimental native PCIe NVMe

The VPP environment provides SPDK with PCI access and DMA mappings through
VPP's VFIO-backed PCI API. It accepts only an explicitly named NVMe BDF
already bound to `vfio-pci`; automatic PCI enumeration, VMD, hotplug and other
PCI device classes are not implemented. An IOMMU must be enabled. Do not bind
a mounted, formatted or system disk to VFIO.

Start the SPDK app without `no-pci`, then attach a dedicated SSD by BDF:

```text
spdk app start name vpp_spdk rpc /run/vpp/spdk.sock
```

```sh
rpc.py -s /run/vpp/spdk.sock bdev_nvme_attach_controller -b Nvme0 -t PCIe \
  -a 0000:53:00.0
```

The BDF above is an example, not a device automatically selected by VPP.
The normal `no-pci` workflow remains unchanged.

In PCI mode, allocations marked `SPDK_MALLOC_DMA` use a VPP-owned, 512 MiB
shared physmem arena mapped into VFIO. The arena uses the default physmem page
size, so it takes a whole page when that page is larger, such as 1 GiB. It is
reserved by the first start without `no-pci` and kept until VPP exits. A start
rejected because the SPDK app is already running reserves nothing. Other
allocations retain the normal in-process VPP environment path; reallocations
preserve their allocation flags. VPP's embedded SPDK application does not
support a secondary SPDK process, and an environment initialization requesting
a nonnegative `shm_id` is rejected. `SPDK_MALLOC_SHARE` alone should therefore
not be interpreted as general multiprocess support.

Native PCIe NVMe was tested on an Intel Optane P4800X with a VPP NVMe/TCP
listener, a Linux initiator on a direct 100-Gb/s link, and both the VPP
RDMA-DV and DPDK mlx5 NIC drivers. Read and write I/O, including CRC32C
write/read verification, completed without I/O errors. These tests used the
copied SPDK socket path.

The SSD joins VPP's single VFIO container, like the NICs that VPP drives
through VFIO, and VPP maps its VLIB buffer pools into that container. The
IOMMU therefore lets the SSD reach the VLIB buffers and the memory mapped for
the other VFIO devices of VPP, not only the arena. This is deliberate: data
that a NIC receives into VLIB buffers can then be written to the SSD without a
copy. The price is that the IOMMU does not isolate the SSD from the other VFIO
devices of VPP. This change only hands addresses in the arena to SPDK
(`spdk_vtophys()` rejects the others), so direct I/O from a received VLIB
buffer to the SSD is not supported yet. The experimental RX/TX zero-copy
bindings remain separate. The fixed DMA arena and device lifecycle remain
experimental.

## Opt-in integration test

`test_integration.py` starts its own VPP process, creates a temporary TAP on
`198.18.16.0/30` and exposes a private 64 MiB Malloc bdev to the Linux NVMe/TCP
initiator. It refuses to run if that subnet already has a route. Three cycles
exercise SPDK startup, 4 KiB and 128 KiB fio CRC verification, controller
disconnect and SPDK shutdown. Only the test NQN is disconnected; the private
TAP is removed when the test VPP exits. Physical interfaces and disks are not
used.

Run it as root in an isolated Linux test environment. It requires fio,
nvme-cli, iproute2, the nvme_tcp kernel module, and a VPP build containing the
SPDK, TAP, ping and unittest plugins. Pass the executable paths with `--vpp`,
`--vppctl`, the plugin directory with `--plugins`, upstream SPDK's `rpc.py`
with `--rpc`, and a new results directory with `--results`. Main/worker CPU
IDs and the cycle count are configurable; use `--help` for all arguments.
The test defaults to a 1 GiB main heap, configurable with `--main-heap-size`,
to leave headroom for aligned Malloc-bdev and iobuf allocations on restart.
