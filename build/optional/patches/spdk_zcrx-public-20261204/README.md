# SPDK socket RX review stack

The tarball is the SPDK master commit `4049fee977ab4`. Applying the
numbered patches in order reproduces the source tree at `a04b9dbf4a16`.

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

The base already includes 27033, 27037, and 29257. The copied-fallback
correction from 29255 is covered by the receive series and is not
applied separately. This stack does not add an experimental TX API or
change PCI support in the VPP plugin.
