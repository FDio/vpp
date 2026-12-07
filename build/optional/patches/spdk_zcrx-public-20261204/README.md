# SPDK socket RX review stack

The tarball is the SPDK master commit `4049fee977ab4`. Apply the
numbered patches in order. Patches 0014–0016 are local RX teardown
validation and safety changes; they are not part of Ben Walker's review series.

- The socket prerequisites include the `recv_next` contract from
  [29893 PS2](https://review.spdk.io/c/spdk/spdk/+/29893/2): an idle socket
  returns `-EAGAIN`; an orderly shutdown returns zero. The XLIO patches
  are ancestors of the reviewed NVMe/TCP changes; VPP does not use XLIO.
- [27046 PS56](https://review.spdk.io/c/spdk/spdk/+/27046/56),
  [27048 PS56](https://review.spdk.io/c/spdk/spdk/+/27048/56), and
  [27049 PS57](https://review.spdk.io/c/spdk/spdk/+/27049/57) add the
  NVMe/TCP zero-copy receive path.
- [29258 PS22](https://review.spdk.io/c/spdk/spdk/+/29258/22) grows the
  receive vectors on demand, retaining the copied fallback.
- [29602 PS7](https://review.spdk.io/c/spdk/spdk/+/29602/7) handles
  receive-tracker starvation separately.
- Patch 0014 refuses to destroy a socket group while `recv_next` buffers
  remain outstanding; patch 0015 tests release before NVMf/TCP poll-group
  teardown. Patch 0016 stops NVMf/TCP teardown if group close fails, because
  its current destroy callback cannot return an error to its caller. Patch
  0017 lets a backend preflight closure before any group implementation is
  removed. The VPP backend uses this to refuse closure while it still owns
  RX tokens or packet buffers; an impossible late mismatch fails closed in
  that backend only. These patches are not yet published upstream. A graceful
  retry path would need a separate SPDK transport-lifecycle change.

The base already includes 27033, 27037, and 29257. The copied-fallback
correction from 29255 is covered by the receive series and is not
applied separately. This stack does not add an experimental TX API or
change PCI support in the VPP plugin.
