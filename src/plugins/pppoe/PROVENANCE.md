SPDX-FileCopyrightText: Copyright (c) 2017 RaydoNetworks.
SPDX-FileCopyrightText: Copyright (c) 2026 Jiajun Liang.
SPDX-License-Identifier: Apache-2.0

Origin and lineage
- The PPPoE client portion of this plugin (pppoe_client*.c/h, pppoe_client.api,
  pppox/) is derived from the PPPoE client glue published by RaydoNetworks at
  https://github.com/raydonetworks/vpp-pppoeclient (Apache-2.0), commit
  83cc5551, 2018-05-07, Zhang Dongya <zhangdongya@raydonetworks.com>.
- src/plugins/pppox/README in that tree states: "Glue code and vpp pppox
  implementation code follow license of vpp project."
- Files originally derived from RaydoNetworks retain their original
  "Copyright (c) 2017 RaydoNetworks." line alongside the
  "Copyright (c) 2026 Jiajun Liang." line. Both are licensed under the
  SPDX identifier "Apache-2.0" recorded at the top of each file.
- Files authored entirely in this tree carry only the Jiajun Liang copyright
  line, still under Apache-2.0. The access concentrator files carry their
  original Intel copyright line under Apache-2.0.
- Every file derived from the RaydoNetworks glue also carries a "Modified
  2026" notice, as required by Apache-2.0 section 4(b) for modified files.
- The pppd subtree present in the 2018 fork (BSD/Mackerras) has been removed.
  The PPP control plane (pppox/ppp_fsm.c, ppp_lcp.c, ppp_ncp.c, ppp_auth.c) is
  an independent 2026 implementation of RFC 1661/1332/1334/1994/5072 and uses
  the vnet crypto hash API (VNET_CRYPTO_HASH_ALG_MD5) for CHAP-MD5; no pppd
  code remains and no pppd identifier is shared.

Changes
- The PPPoE client has been adapted to the in-tree VPP plugin interface and
  consolidated with the existing PPPoE access concentrator plugin in
  src/plugins/pppoe, sharing the wire-format header, discovery codes and tag
  definitions (pppoe.h), the unified 0x8863/0x8864 entry node and the build
  target.
