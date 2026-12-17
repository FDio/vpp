# SPDX-License-Identifier: Apache-2.0
"""Capability guards for the FIPS build profile and OpenSSL provider policy."""

import hashlib
import json
from typing import Any

from config import config


def fips_capabilities(test: Any) -> dict[str, Any]:
    """Read capabilities once per VPP API connection, after VPP has started."""
    capabilities = vars(test.vapi).get("_test_fips_capabilities")
    if capabilities is None:
        capabilities = json.loads(test.vapi.cli("test crypto fips"))
        test.assertIsInstance(capabilities["enabled"], bool)
        test.assertIsInstance(capabilities["build_non_fips_components"], bool)
        test.vapi._test_fips_capabilities = capabilities
    return capabilities


def require_fips_crypto(
    test: Any, *, cipher: str | None = None, digest: str | None = None
) -> None:
    """Skip a case only when its primitives are excluded by the build or provider."""
    if config.build_non_fips_components:
        return
    capabilities = fips_capabilities(test)
    for kind, name in (("ciphers", cipher), ("digests", digest)):
        if name is None:
            continue
        supported = capabilities[kind][name]
        test.assertIsInstance(supported, bool)
        if not supported:
            test.skipTest(
                f"{name} unavailable under VPP's build or OpenSSL provider policy"
            )
    if digest is not None:
        try:
            hashlib.new(digest, b"FIPS capability probe")
        except ValueError:
            test.skipTest(f"{digest} unavailable in the Python FIPS peer")


def require_fips_esp(test: Any, algorithm: dict[str, Any]) -> None:
    """Check the cipher and integrity primitives of an ESP matrix case."""
    if config.build_non_fips_components:
        return
    name = algorithm["scapy-crypto"]
    if name.startswith("AES-"):
        mode = name.removeprefix("AES-").replace("NULL-GMAC", "GCM")
        cipher = f"AES-{len(algorithm['key']) * 8}-{mode}"
    else:
        cipher = {
            "NULL": None,
            "3DES": "DES-EDE3-CBC",
            "DES": "DES-CBC",
            "CHACHA20-POLY1305": "CHACHA20-POLY1305",
        }[name]
    integrity = algorithm["scapy-integ"]
    try:
        digest = {
            "NULL": None,
            "HMAC-MD5-96": "MD5",
            "HMAC-SHA1-96": "SHA1",
            "SHA2-256-128": "SHA256",
            "SHA2-384-192": "SHA384",
            "SHA2-512-256": "SHA512",
        }[integrity]
    except KeyError:
        raise ValueError(f"no FIPS capability mapping for {integrity}") from None
    require_fips_crypto(test, cipher=cipher, digest=digest)

    from cryptography.hazmat.backends import default_backend
    from scapy.layers.ipsec import AUTH_ALGOS, CRYPT_ALGOS

    backend = default_backend()
    peer_cipher = CRYPT_ALGOS[name]
    if peer_cipher.cipher is not None:
        primitive = peer_cipher.cipher(algorithm["key"])
        iv_len = 12 if "GCM" in cipher else primitive.block_size // 8
        if not backend.cipher_supported(primitive, peer_cipher.mode(bytes(iv_len))):
            test.skipTest(f"{cipher} unavailable in the Python FIPS peer")
    if digest is not None and not backend.hmac_supported(
        AUTH_ALGOS[integrity].digestmod()
    ):
        test.skipTest(f"{integrity} unavailable in the Python FIPS peer")
