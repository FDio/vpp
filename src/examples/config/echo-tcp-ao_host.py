#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

"""The host side of echo-tcp-ao.yaml: connects to the TCP echo of VPP with
one of the TCP-AO keys of the config, sends a line and prints the echo.
Needs Linux 6.7 or later.

  echo-tcp-ao_host.py [sha1|cmac]
"""

import socket
import struct
import sys

TCP_AO_ADD_KEY = 38
TCP_AO_KEYF_EXCLUDE_OPT = 2
VPP = "10.255.0.1"

# the keys of the config, with sndid and rcvid swapped
KEYS = {
    "sha1": ("hmac(sha1)", 2, 1, 0, b"test-secret"),
    "cmac": (
        "cmac(aes128)",
        4,
        3,
        TCP_AO_KEYF_EXCLUDE_OPT,
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
    ),
}

alg, sndid, rcvid, flags, key = KEYS[sys.argv[1] if len(sys.argv) > 1 else "sha1"]

# struct tcp_ao_add of linux/tcp.h: the peer, the algorithm, the prefix
# length, sndid, rcvid, the MAC length, the flags and the key
ao = struct.pack(
    "=H2x4s120x64s10x6B80s",
    socket.AF_INET,
    socket.inet_aton(VPP),
    alg.encode(),
    32,
    sndid,
    rcvid,
    12,
    flags,
    len(key),
    key,
)

s = socket.socket()
s.setsockopt(socket.IPPROTO_TCP, TCP_AO_ADD_KEY, ao)
s.settimeout(5)
s.connect((VPP, 1234))
s.sendall(b"hello over TCP-AO\n")
print(s.recv(100).decode(), end="")
