# Native UET termination in VPP

This RFC runs the UEC reference transport on VPP workers. The context plugin
opens one libuet instance per VPP process and dispatches frames to the
owner of their PDS context. The OFI channel plugin connects applications to
each worker through SSVM submission and completion rings.

## Build and test

Use the public [UET VPP lab](https://github.com/jtollet/uet-vpp-lab/pull/2)
to build the matching reference library, the standalone libfabric provider
and the tagged traffic client. The lab uses public libfabric from OFIWG.

From the VPP source checkout, point CMake at the lab build's reference tree.

```sh
mkdir -p "$HOME/uet-review"
review=$HOME/uet-review
git clone --branch review/native-libfabric-provider \
  https://github.com/jtollet/uet-vpp-lab.git "$review/lab"
bash "$review/lab/native-preview/build.sh" "$review/lab-build"

cmake -S src -B "$review/vpp-build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$review/vpp-install" \
  -DVPP_DRIVERS=none -DVPP_CRYPTO_ENGINES=none \
  -DVPP_BUILD_VPPINFRA_TESTS=OFF -DVPP_USE_LTO=OFF \
  -DVPP_PLUGINS=af_packet,uet-native-context,uet-native-ofi-channel \
  -DVPP_UET_REF_ROOT="$review/lab-build/uet-ref-prov"
cmake --build "$review/vpp-build" --parallel 4
cmake --install "$review/vpp-build"
```

A normal VPP build skips both plugins. An enabled build installs the
plugins with disabled-by-default registration. The smoke fixture enables
them on two VPP instances over an isolated veth pair. It checks tagged
payloads and CQ results in both directions.

```sh
case_dir=$review/smoke-build
mkdir -p "$case_dir/plugin-build/lib/vpp_plugins" "$case_dir/uet-ref-prov"
cp -R "$review/lab-build/provider" "$case_dir/"
cp "$review/lab-build/fabric-client" "$review/lab-build/fabric-lib" "$case_dir/"
cp "$review/lab-build/uet-ref-prov/libuet_fabric.so" "$case_dir/uet-ref-prov/"
printf '%s\n' "$review/vpp-install" > "$case_dir/vpp-prefix"
sudo python3 "$review/lab/native-preview/smoke.py" "$case_dir"
sudo python3 "$review/lab/native-preview/smoke.py" "$case_dir" --tx-loan
```

The `library` CLI argument names the matching libuet shared library.
The `support` argument names the public libfabric shared library used for
the fabric info helpers. VPP keeps these two libraries loaded for the
lifetime of the process. Close all fabric channels before closing the
contexts. The same library paths can be used to reopen the contexts.

## Reference interface

Build the plugin and libuet against the same revision. The prototype
uses the execution-context API in [UEC RFC #177](https://github.com/ultraethernet/uet-ref-prov/pull/177)
and the buffer and progress interfaces in the lab's reference stack.
A supported libuet API would cover three private accesses.

- Register NIC next-hop, TX and buffer callbacks and set the local NIC MAC.
- Configure and query the maximum payload size on the libuet instance.
- Read the owner slot of a routed context and set its UDP flow entropy.

The CLI and SSVM channel protocol are experimental. This channel supports
tagged send and receive, including TX loans. The lab encodes a context
index in its tags. The OFI channel translates that convention into an
explicit context index before calling the transport and preserves the tag.
