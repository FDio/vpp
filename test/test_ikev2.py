import os
import socket
import time
from copy import copy
from datetime import datetime, timedelta, timezone
from socket import inet_pton
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import dh, ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x448 import (
    X448PrivateKey,
    X448PublicKey,
)
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from ipaddress import IPv4Address, IPv6Address, ip_address
import unittest
from config import config
from scapy.layers.ipsec import ESP, SecurityAssociation
from scapy.layers.inet import IP, UDP, Ether, fragment
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import GRE
from scapy.packet import Packet, raw, Raw, NoPayload
from scapy.plist import PacketList
from scapy.utils import long_converter
from framework import VppTestCase
from asfframework import (
    VppTestRunner,
)
from vpp_pg_interface import CaptureTimeoutError, is_ipv6_misc
from vpp_ikev2 import Profile, IDType, AuthMethod, PPKIDType
from vpp_ipip_tun_interface import VppIpIpTunInterface
from vpp_ipsec import VppIpsecSA
from vpp_gre_interface import VppGreInterface
from vpp_ip_route import VppIpRoute, VppIpTable, VppRoutePath
from vpp_papi import VppEnum
from vpp_papi_exceptions import CliFailedCommandError
from vpp_yaml_testcase import VppYamlTestCase, VppYamlBadConfigTestCase

try:
    text_type = unicode
except NameError:
    text_type = str

# DER AlgorithmIdentifier, RFC 7427 appendix A.1.2: sha256WithRSAEncryption
SHA256_WITH_RSA = bytes.fromhex("300d06092a864886f70d01010b0500")

# RFC 7427 appendix A.4.3: RSASSA-PSS with SHA-256, salt length 32
PSS_SHA256 = bytes.fromhex(
    "304606092a864886f70d01010a3039a00f300d06096086480165030402010500"
    "a11c301a06092a864886f70d010108300d06096086480165030402010500"
    "a203020120a303020101"
)
# the same parameters without the default trailerField, as a DER encoder writes them
PSS_SHA256_DER = bytes.fromhex(
    "304106092a864886f70d01010a3034a00f300d06096086480165030402010500"
    "a11c301a06092a864886f70d010108300d06096086480165030402010500"
    "a203020120"
)
# RFC 7427 appendix A.1.1, A.1.3, A.1.4
SHA1_WITH_RSA = bytes.fromhex("300d06092a864886f70d0101050500")
SHA384_WITH_RSA = bytes.fromhex("300d06092a864886f70d01010c0500")
SHA512_WITH_RSA = bytes.fromhex("300d06092a864886f70d01010d0500")
# the same identifiers without the NULL parameters, RFC 4055 section 5
SHA256_WITH_RSA_ABSENT = bytes.fromhex("300b06092a864886f70d01010b")
SHA384_WITH_RSA_ABSENT = bytes.fromhex("300b06092a864886f70d01010c")
SHA512_WITH_RSA_ABSENT = bytes.fromhex("300b06092a864886f70d01010d")

_PSS = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
# AlgorithmIdentifier -> (padding, hash)
SIGNATURE_SCHEMES = {
    SHA256_WITH_RSA: (padding.PKCS1v15(), hashes.SHA256()),
    SHA384_WITH_RSA: (padding.PKCS1v15(), hashes.SHA384()),
    SHA512_WITH_RSA: (padding.PKCS1v15(), hashes.SHA512()),
    SHA256_WITH_RSA_ABSENT: (padding.PKCS1v15(), hashes.SHA256()),
    SHA384_WITH_RSA_ABSENT: (padding.PKCS1v15(), hashes.SHA384()),
    SHA512_WITH_RSA_ABSENT: (padding.PKCS1v15(), hashes.SHA512()),
    PSS_SHA256: (_PSS, hashes.SHA256()),
    PSS_SHA256_DER: (_PSS, hashes.SHA256()),
    SHA1_WITH_RSA: (padding.PKCS1v15(), hashes.SHA1()),
}

KEY_PAD = b"Key Pad for IKEv2"
SALT_SIZE = 4
GCM_ICV_SIZE = 16
GCM_IV_SIZE = 8
NOTIFY_AUTHENTICATION_FAILED = 24
NOTIFY_USE_PPK = 16435
NOTIFY_PPK_IDENTITY = 16436
NOTIFY_NO_PPK_AUTH = 16437
# RFC 7296 section 3.10.1
USE_TRANSPORT_MODE = 16391
AEAD_CRYPTOS = {"AES-GCM-16ICV", "CHACHA20-POLY1305"}


# defined in rfc3526
# tuple structure is (p, g, key_len)
DH = {
    "2048MODPgr": (
        long_converter("""
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AACAA68 FFFFFFFF FFFFFFFF"""),
        2,
        256,
    ),
    "3072MODPgr": (
        long_converter("""
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AAAC42D AD33170D 04507A33 A85521AB DF1CBA64
    ECFB8504 58DBEF0A 8AEA7157 5D060C7D B3970F85 A6E1E4C7
    ABF5AE8C DB0933D7 1E8C94E0 4A25619D CEE3D226 1AD2EE6B
    F12FFA06 D98A0864 D8760273 3EC86A64 521F2B18 177B200C
    BBE11757 7A615D6C 770988C0 BAD946E2 08E24FA0 74E5AB31
    43DB5BFC E0FD108E 4B82D120 A93AD2CA FFFFFFFF FFFFFFFF"""),
        2,
        384,
    ),
}

# RFC 5903 ECP groups, keyed by the scapy GroupDesc names
ECP = {
    "256randECPgr": ec.SECP256R1(),
    "384randECPgr": ec.SECP384R1(),
    "521randECPgr": ec.SECP521R1(),
}

# IANA Transform Type 4 IDs of the groups above, by scapy GroupDesc name
DH_GROUP_IDS = {
    14: "2048MODPgr",
    15: "3072MODPgr",
    19: "256randECPgr",
    20: "384randECPgr",
    21: "521randECPgr",
    31: "CURVE25519gr",
    32: "CURVE448gr",
}

DH_CURVES = {
    "CURVE25519gr": (X25519PrivateKey, X25519PublicKey, 32),
    "CURVE448gr": (X448PrivateKey, X448PublicKey, 56),
}

DH_TRANSFORM_IDS = {
    "CURVE25519gr": 31,
    "CURVE448gr": 32,
}


class CryptoAlgo(object):
    def __init__(self, name, cipher, mode, aead_cipher=None):
        self.name = name
        self.cipher = cipher
        self.mode = mode
        self.aead_cipher = aead_cipher
        if self.aead_cipher is not None:
            self.bs = 1
            self.iv_len = GCM_IV_SIZE
        elif self.cipher is not None:
            self.bs = self.cipher.block_size // 8

            if self.name in AEAD_CRYPTOS:
                self.iv_len = GCM_IV_SIZE
            else:
                self.iv_len = self.bs

    def encrypt(self, data, key, aad=None):
        iv = os.urandom(self.iv_len)
        if aad is None:
            encryptor = Cipher(
                self.cipher(key), self.mode(iv), default_backend()
            ).encryptor()
            return iv + encryptor.update(data) + encryptor.finalize()
        else:
            salt = key[-SALT_SIZE:]
            nonce = salt + iv
            if self.aead_cipher is not None:
                data = self.aead_cipher(key[:-SALT_SIZE]).encrypt(nonce, data, aad)
            else:
                encryptor = Cipher(
                    self.cipher(key[:-SALT_SIZE]), self.mode(nonce), default_backend()
                ).encryptor()
                encryptor.authenticate_additional_data(aad)
                data = encryptor.update(data) + encryptor.finalize()
                data += encryptor.tag[:GCM_ICV_SIZE]
            return iv + data

    def decrypt(self, data, key, aad=None, icv=None):
        if aad is None:
            iv = data[: self.iv_len]
            ct = data[self.iv_len :]
            decryptor = Cipher(
                algorithms.AES(key), self.mode(iv), default_backend()
            ).decryptor()
            return decryptor.update(ct) + decryptor.finalize()
        else:
            salt = key[-SALT_SIZE:]
            nonce = salt + data[:GCM_IV_SIZE]
            ct = data[GCM_IV_SIZE:]
            key = key[:-SALT_SIZE]
            if self.aead_cipher is not None:
                return self.aead_cipher(key).decrypt(nonce, ct + icv, aad)
            decryptor = Cipher(
                algorithms.AES(key), self.mode(nonce, icv, len(icv)), default_backend()
            ).decryptor()
            decryptor.authenticate_additional_data(aad)
            return decryptor.update(ct) + decryptor.finalize()

    def pad(self, data):
        pad_len = (len(data) // self.bs + 1) * self.bs - len(data)
        data = data + b"\x00" * (pad_len - 1)
        return data + bytes([pad_len - 1])


class AuthAlgo(object):
    def __init__(self, name, mac, mod, key_len, trunc_len=None):
        self.name = name
        self.mac = mac
        self.mod = mod
        self.key_len = key_len
        self.trunc_len = trunc_len or key_len


CRYPTO_ALGOS = {
    "NULL": CryptoAlgo("NULL", cipher=None, mode=None),
    "AES-CBC": CryptoAlgo("AES-CBC", cipher=algorithms.AES, mode=modes.CBC),
    "AES-CTR": CryptoAlgo("AES-CTR", cipher=algorithms.AES, mode=modes.CTR),
    "AES-GCM-16ICV": CryptoAlgo("AES-GCM-16ICV", cipher=algorithms.AES, mode=modes.GCM),
    "CHACHA20-POLY1305": CryptoAlgo(
        "CHACHA20-POLY1305",
        cipher=None,
        mode=None,
        aead_cipher=ChaCha20Poly1305,
    ),
}

AUTH_ALGOS = {
    "NULL": AuthAlgo("NULL", mac=None, mod=None, key_len=0, trunc_len=0),
    "AES-CMAC-96": AuthAlgo("AES-CMAC-96", CMAC, algorithms.AES, 16, 12),
    "AES-128-GMAC": AuthAlgo(
        "AES-128-GMAC", mac=None, mod=None, key_len=16, trunc_len=16
    ),
    "AES-192-GMAC": AuthAlgo(
        "AES-192-GMAC", mac=None, mod=None, key_len=24, trunc_len=16
    ),
    "AES-256-GMAC": AuthAlgo(
        "AES-256-GMAC", mac=None, mod=None, key_len=32, trunc_len=16
    ),
    "HMAC-SHA1-96": AuthAlgo("HMAC-SHA1-96", hmac.HMAC, hashes.SHA1, 20, 12),
    "SHA2-256-128": AuthAlgo("SHA2-256-128", hmac.HMAC, hashes.SHA256, 32, 16),
    "SHA2-384-192": AuthAlgo("SHA2-384-192", hmac.HMAC, hashes.SHA256, 48, 24),
    "SHA2-512-256": AuthAlgo("SHA2-512-256", hmac.HMAC, hashes.SHA256, 64, 32),
}

PRF_ALGOS = {
    "NULL": AuthAlgo("NULL", mac=None, mod=None, key_len=0, trunc_len=0),
    "PRF_HMAC_SHA2_256": AuthAlgo("PRF_HMAC_SHA2_256", hmac.HMAC, hashes.SHA256, 32),
    "PRF_AES128_CMAC": AuthAlgo("PRF_AES128_CMAC", CMAC, algorithms.AES, 16),
}

CRYPTO_IDS = {
    11: "NULL",
    12: "AES-CBC",
    13: "AES-CTR",
    20: "AES-GCM-16ICV",
    28: "CHACHA20-POLY1305",
}

ENCR_TRANSFORM_IDS = {
    "NULL": 11,
    "AES-CBC": 12,
    "AES-CTR": 13,
    "AES-GCM-16ICV": 20,
    "CHACHA20-POLY1305": 28,
}

PRF_TRANSFORM_IDS = {
    "PRF_HMAC_SHA2_256": 5,
    "PRF_AES128_CMAC": 8,
}

INTEG_IDS = {
    2: "HMAC-SHA1-96",
    8: "AES-CMAC-96",
    9: "AES-128-GMAC",
    10: "AES-192-GMAC",
    11: "AES-256-GMAC",
    12: "SHA2-256-128",
    13: "SHA2-384-192",
    14: "SHA2-512-256",
}

INTEG_TRANSFORM_IDS = {
    "NULL": 0,
    "HMAC-SHA1-96": 2,
    "AES-128-GMAC": 9,
    "AES-192-GMAC": 10,
    "AES-256-GMAC": 11,
    "SHA2-256-128": 12,
    "SHA2-384-192": 13,
    "SHA2-512-256": 14,
}

GMAC_INTEG_ALGOS = {"AES-128-GMAC", "AES-192-GMAC", "AES-256-GMAC"}
INTEG_TRANSFORM_IDS = {
    "NULL": 0,
    "HMAC-SHA1-96": 2,
    "AES-CMAC-96": 8,
    "AES-128-GMAC": 9,
    "AES-192-GMAC": 10,
    "AES-256-GMAC": 11,
    "SHA2-256-128": 12,
    "SHA2-384-192": 13,
    "SHA2-512-256": 14,
}


class IKEv2ChildSA(object):
    def __init__(self, local_ts, remote_ts, is_initiator):
        spi = os.urandom(4)
        if is_initiator:
            self.ispi = spi
            self.rspi = None
        else:
            self.rspi = spi
            self.ispi = None
        self.local_ts = local_ts
        self.remote_ts = remote_ts


class IKEv2SA(object):
    def __init__(
        self,
        test,
        is_initiator=True,
        i_id=None,
        r_id=None,
        spi=b"\x01\x02\x03\x04\x05\x06\x07\x08",
        id_type="fqdn",
        nonce=None,
        auth_data=None,
        local_ts=None,
        remote_ts=None,
        auth_method="shared-key",
        priv_key=None,
        i_natt=False,
        r_natt=False,
        udp_encap=False,
    ):
        self.udp_encap = udp_encap
        self.i_natt = i_natt
        self.r_natt = r_natt
        if i_natt or r_natt:
            self.sport = 4500
            self.dport = 4500
        else:
            self.sport = 500
            self.dport = 500
        self.msg_id = 0
        self.dh_params = None
        self.ecdh_private_key = None
        self.test = test
        self.priv_key = priv_key
        self.is_initiator = is_initiator
        nonce = nonce or os.urandom(32)
        self.auth_data = auth_data
        self.raw_auth_data = auth_data
        self.i_id = i_id
        self.r_id = r_id
        if isinstance(id_type, str):
            self.id_type = IDType.value(id_type)
        else:
            self.id_type = id_type
        self.auth_method = auth_method
        if self.is_initiator:
            self.rspi = 8 * b"\x00"
            self.ispi = spi
            self.i_nonce = nonce
        else:
            self.rspi = spi
            self.ispi = 8 * b"\x00"
            self.r_nonce = nonce
        self.child_sas = [IKEv2ChildSA(local_ts, remote_ts, self.is_initiator)]

    def new_msg_id(self):
        self.msg_id += 1
        return self.msg_id

    @property
    def my_dh_pub_key(self):
        if self.is_initiator:
            return self.i_dh_data
        return self.r_dh_data

    @property
    def peer_dh_pub_key(self):
        if self.is_initiator:
            return self.r_dh_data
        return self.i_dh_data

    @property
    def natt(self):
        return self.i_natt or self.r_natt

    def compute_secret(self):
        peer = self.peer_dh_pub_key
        if self.ike_dh in ECP:
            curve = ECP[self.ike_dh]
            clen = (curve.key_size + 7) // 8
            pub = ec.EllipticCurvePublicNumbers(
                int.from_bytes(peer[:clen], "big"),
                int.from_bytes(peer[clen:], "big"),
                curve,
            ).public_key()
            if self.ecdh_private_key is None:
                raise ValueError("ECDH private key is not generated")
            # RFC 5903 section 7: the shared secret is the x coordinate only
            return self.ecdh_private_key.exchange(ec.ECDH(), pub)
        priv = self.dh_private_key
        if self.ike_dh in DH_CURVES:
            _, pub_cls, _ = DH_CURVES[self.ike_dh]
            return priv.exchange(pub_cls.from_public_bytes(peer))
        p, g, l = self.ike_group
        return pow(
            int.from_bytes(peer, "big"), int.from_bytes(priv, "big"), p
        ).to_bytes(l, "big")

    def generate_dh_data(self):
        # generate DH keys
        if self.ike_dh in ECP:
            # RFC 5903 section 7: the KE public value is x | y, each
            # left-padded to the coordinate length
            curve = ECP[self.ike_dh]
            clen = (curve.key_size + 7) // 8
            self.ecdh_private_key = ec.generate_private_key(curve)
            n = self.ecdh_private_key.public_key().public_numbers()
            data = n.x.to_bytes(clen, "big") + n.y.to_bytes(clen, "big")
            if self.is_initiator:
                self.i_dh_data = data
            else:
                self.r_dh_data = data
            return

        if self.ike_dh in DH_CURVES:
            priv_cls, _, key_len = DH_CURVES[self.ike_dh]
            priv = priv_cls.generate()
            pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self.dh_private_key = priv
            if self.is_initiator:
                self.i_dh_data = pub
            else:
                self.r_dh_data = pub
            self.ike_group = key_len
            return

        if self.ike_dh not in DH:
            raise NotImplementedError("%s not in DH group" % self.ike_dh)

        if self.dh_params is None:
            dhg = DH[self.ike_dh]
            pn = dh.DHParameterNumbers(dhg[0], dhg[1])
            self.dh_params = pn.parameters(default_backend())

        priv = self.dh_params.generate_private_key()
        pub = priv.public_key()
        x = priv.private_numbers().x
        self.dh_private_key = x.to_bytes(priv.key_size // 8, "big")
        y = pub.public_numbers().y

        if self.is_initiator:
            self.i_dh_data = y.to_bytes(pub.key_size // 8, "big")
        else:
            self.r_dh_data = y.to_bytes(pub.key_size // 8, "big")

    def complete_dh_data(self):
        self.dh_shared_secret = self.compute_secret()

    def calc_child_keys(self, kex=False):
        s = self.i_nonce + self.r_nonce
        if kex:
            s = self.dh_shared_secret + s
        c = self.child_sas[0]

        encr_key_len = self.esp_crypto_key_len
        integ_key_len = self.esp_integ_alg.key_len
        salt_len = (
            4
            if self.esp_crypto in ["AES-CTR"]
            or self.esp_integ in GMAC_INTEG_ALGOS
            or not integ_key_len
            else 0
        )

        l = integ_key_len * 2 + (encr_key_len + salt_len) * 2
        keymat = self.calc_prfplus(self.sk_d, s, l)

        pos = 0
        c.sk_ei = keymat[pos : pos + encr_key_len]
        pos += encr_key_len

        if salt_len:
            c.salt_ei = keymat[pos : pos + salt_len]
            pos += salt_len

        if integ_key_len:
            c.sk_ai = keymat[pos : pos + integ_key_len]
            pos += integ_key_len

        c.sk_er = keymat[pos : pos + encr_key_len]
        pos += encr_key_len

        if salt_len:
            c.salt_er = keymat[pos : pos + salt_len]
            pos += salt_len

        if integ_key_len:
            c.sk_ar = keymat[pos : pos + integ_key_len]
            pos += integ_key_len

    def calc_prfplus(self, key, seed, length):
        r = b""
        t = None
        x = 1
        while len(r) < length and x < 255:
            if t is not None:
                s = t
            else:
                s = b""
            s = s + seed + bytes([x])
            t = self.calc_prf(key, s)
            r = r + t
            x = x + 1

        if x == 255:
            return None
        return r

    def compute_mac(self, algo, key, data):
        if algo.mac is hmac.HMAC:
            h = algo.mac(key, algo.mod(), backend=default_backend())
        else:
            if algo.name == "PRF_AES128_CMAC" and len(key) != algo.key_len:
                h = algo.mac(
                    algo.mod(b"\x00" * algo.key_len), backend=default_backend()
                )
                h.update(key)
                key = h.finalize()
            h = algo.mac(algo.mod(key), backend=default_backend())
        h.update(data)
        return h.finalize()

    def calc_prf(self, key, data):
        return self.compute_mac(self.ike_prf_alg, key, data)

    def calc_keys(self, sk_d=None):
        if sk_d is None:
            # SKEYSEED = prf(Ni | Nr, g^ir)
            self.skeyseed = self.calc_prf(
                self.i_nonce + self.r_nonce, self.dh_shared_secret
            )
        else:
            # SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr)
            self.skeyseed = self.calc_prf(
                sk_d, self.dh_shared_secret + self.i_nonce + self.r_nonce
            )

        # calculate S = Ni | Nr | SPIi SPIr
        s = self.i_nonce + self.r_nonce + self.ispi + self.rspi

        prf_key_trunc = self.ike_prf_alg.trunc_len
        encr_key_len = self.ike_crypto_key_len
        tr_prf_key_len = self.ike_prf_alg.key_len
        integ_key_len = self.ike_integ_alg.key_len
        if integ_key_len == 0:
            salt_size = 4
        else:
            salt_size = 0

        l = (
            prf_key_trunc
            + integ_key_len * 2
            + encr_key_len * 2
            + tr_prf_key_len * 2
            + salt_size * 2
        )
        keymat = self.calc_prfplus(self.skeyseed, s, l)

        pos = 0
        self.sk_d = keymat[: pos + prf_key_trunc]
        pos += prf_key_trunc

        self.sk_ai = keymat[pos : pos + integ_key_len]
        pos += integ_key_len
        self.sk_ar = keymat[pos : pos + integ_key_len]
        pos += integ_key_len

        self.sk_ei = keymat[pos : pos + encr_key_len + salt_size]
        pos += encr_key_len + salt_size
        self.sk_er = keymat[pos : pos + encr_key_len + salt_size]
        pos += encr_key_len + salt_size

        self.sk_pi = keymat[pos : pos + tr_prf_key_len]
        pos += tr_prf_key_len
        self.sk_pr = keymat[pos : pos + tr_prf_key_len]

    def apply_ppk_keys(self, ppk_secret):
        self.sk_d_no_ppk = self.sk_d
        self.sk_pi_no_ppk = self.sk_pi
        self.sk_pr_no_ppk = self.sk_pr
        self.sk_d = self.calc_prfplus(ppk_secret, self.sk_d, len(self.sk_d))[
            : len(self.sk_d)
        ]
        self.sk_pi = self.calc_prfplus(ppk_secret, self.sk_pi, len(self.sk_pi))[
            : len(self.sk_pi)
        ]
        self.sk_pr = self.calc_prfplus(ppk_secret, self.sk_pr, len(self.sk_pr))[
            : len(self.sk_pr)
        ]

    # hash identifiers announced in SIGNATURE_HASH_ALGORITHMS, None for no notify
    sig_hashes = None
    peer_sig_hashes = None

    @property
    def use_digital_signature(self):
        """RFC 7427 section 3: method 14 once both ends sent the notify."""
        return self.sig_hashes is not None and self.peer_sig_hashes is not None

    # set by negative tests to put another method number on the wire
    force_auth_method = None
    # AlgorithmIdentifier the peer signs method 14 with, a key of SIGNATURE_SCHEMES
    sig_algid = None

    def digital_signature(self, authmsg, algid=None, key=None):
        """Authentication Data of method 14, RFC 7427 section 3:
        length octet, AlgorithmIdentifier, signature."""
        algid = algid or SHA256_WITH_RSA
        pad, md = SIGNATURE_SCHEMES[algid]
        return (
            bytes([len(algid)]) + algid + (key or self.priv_key).sign(authmsg, pad, md)
        )

    @property
    def wire_auth_method(self):
        if self.force_auth_method is not None:
            return self.force_auth_method
        if self.auth_method == "rsa-sig" and self.use_digital_signature:
            return AuthMethod.value("digital-signature")
        return AuthMethod.value(self.auth_method)

    def generate_authmsg(self, packet, is_responder=None, key=None):
        if is_responder is None:
            is_responder = not self.is_initiator
        if not is_responder:
            id = self.i_id
            nonce = self.r_nonce
            key = key if key is not None else self.sk_pi
        else:
            id = self.r_id
            nonce = self.i_nonce
            key = key if key is not None else self.sk_pr
        data = bytes([self.id_type, 0, 0, 0]) + id
        id_hash = self.calc_prf(key, data)
        return packet + nonce + id_hash

    def calc_auth(self, packet, is_responder=None, key=None):
        authmsg = self.generate_authmsg(raw(packet), is_responder=is_responder, key=key)
        if self.auth_method == "shared-key":
            psk = self.calc_prf(self.raw_auth_data, KEY_PAD)
            return self.calc_prf(psk, authmsg)
        elif self.auth_method == "rsa-sig" and self.use_digital_signature:
            return self.digital_signature(authmsg, self.sig_algid)
        elif self.auth_method == "rsa-sig":
            return self.priv_key.sign(authmsg, padding.PKCS1v15(), hashes.SHA1())
        else:
            raise TypeError("unknown auth method type!")

    def auth_init(self):
        if self.is_initiator:
            packet = self.init_req_packet
        else:
            packet = self.init_resp_packet
        self.auth_data = self.calc_auth(packet)

    def encrypt(self, data, aad=None):
        data = self.ike_crypto_alg.pad(data)
        return self.ike_crypto_alg.encrypt(data, self.my_cryptokey, aad)

    @property
    def peer_authkey(self):
        if self.is_initiator:
            return self.sk_ar
        return self.sk_ai

    @property
    def my_authkey(self):
        if self.is_initiator:
            return self.sk_ai
        return self.sk_ar

    @property
    def my_cryptokey(self):
        if self.is_initiator:
            return self.sk_ei
        return self.sk_er

    @property
    def peer_cryptokey(self):
        if self.is_initiator:
            return self.sk_er
        return self.sk_ei

    def concat(self, alg, key_len):
        return alg + "-" + str(key_len * 8)

    @property
    def vpp_ike_cypto_alg(self):
        return self.concat(self.ike_crypto, self.ike_crypto_key_len)

    @property
    def vpp_esp_cypto_alg(self):
        if self.esp_integ in GMAC_INTEG_ALGOS:
            return "AES-NULL-GMAC-" + str(self.esp_integ_alg.key_len * 8)
        return self.concat(self.esp_crypto, self.esp_crypto_key_len)

    def verify_hmac(self, ikemsg):
        integ_trunc = self.ike_integ_alg.trunc_len
        exp_hmac = ikemsg[-integ_trunc:]
        data = ikemsg[:-integ_trunc]
        computed_hmac = self.compute_hmac(self.peer_authkey, data)
        self.test.assertEqual(computed_hmac[:integ_trunc], exp_hmac)

    def compute_hmac(self, key, data):
        return self.compute_mac(self.ike_integ_alg, key, data)

    def decrypt(self, data, aad=None, icv=None):
        return self.ike_crypto_alg.decrypt(data, self.peer_cryptokey, aad, icv)

    def hmac_and_decrypt(self, ike):
        ep = ike[ikev2.IKEv2_payload_Encrypted]
        if self.ike_crypto in AEAD_CRYPTOS:
            aad_len = len(ikev2.IKEv2_payload_Encrypted()) + len(ikev2.IKEv2())
            ct = ep.load[:-GCM_ICV_SIZE]
            tag = ep.load[-GCM_ICV_SIZE:]
            plain = self.decrypt(ct, raw(ike)[:aad_len], tag)
        else:
            self.verify_hmac(raw(ike))
            integ_trunc = self.ike_integ_alg.trunc_len

            # remove ICV and decrypt payload
            ct = ep.load[:-integ_trunc]
            plain = self.decrypt(ct)
        # remove padding
        pad_len = plain[-1]
        return plain[: -pad_len - 1]

    def build_ts_addr(self, ts, version):
        return {
            "starting_address_v" + version: ts["start_addr"],
            "ending_address_v" + version: ts["end_addr"],
        }

    def generate_ts(self, is_ip4):
        c = self.child_sas[0]
        ts_data = {"IP_protocol_ID": 0, "start_port": 0, "end_port": 0xFFFF}
        if is_ip4:
            ts_data.update(self.build_ts_addr(c.local_ts, "4"))
            ts1 = ikev2.IPv4TrafficSelector(**ts_data)
            ts_data.update(self.build_ts_addr(c.remote_ts, "4"))
            ts2 = ikev2.IPv4TrafficSelector(**ts_data)
        else:
            ts_data["length"] = 40
            ts_data.update(self.build_ts_addr(c.local_ts, "6"))
            ts1 = ikev2.IPv6TrafficSelector(**ts_data)
            ts_data.update(self.build_ts_addr(c.remote_ts, "6"))
            ts2 = ikev2.IPv6TrafficSelector(**ts_data)

        if self.is_initiator:
            return ([ts1], [ts2])
        return ([ts2], [ts1])

    def set_ike_props(self, crypto, crypto_key_len, integ, prf, dh):
        if crypto not in CRYPTO_ALGOS:
            raise TypeError("unsupported encryption algo %r" % crypto)
        self.ike_crypto = crypto
        self.ike_crypto_alg = CRYPTO_ALGOS[crypto]
        self.ike_crypto_key_len = crypto_key_len

        if integ not in AUTH_ALGOS:
            raise TypeError("unsupported auth algo %r" % integ)
        self.ike_integ = None if integ == "NULL" else integ
        self.ike_integ_alg = AUTH_ALGOS[integ]

        if prf not in PRF_ALGOS:
            raise TypeError("unsupported prf algo %r" % prf)
        self.ike_prf = prf
        self.ike_prf_alg = PRF_ALGOS[prf]
        self.ike_dh = dh
        self.ike_dh_id = DH_TRANSFORM_IDS.get(dh, dh)
        # MODP parameters; ECP and curve groups are handled separately
        self.ike_group = DH.get(dh)
        if dh not in DH and dh not in ECP and dh not in DH_CURVES:
            raise TypeError("unsupported dh group %r" % dh)

    def set_esp_props(self, crypto, crypto_key_len, integ):
        self.esp_crypto_key_len = crypto_key_len
        if crypto not in CRYPTO_ALGOS:
            raise TypeError("unsupported encryption algo %r" % crypto)
        self.esp_crypto = crypto
        self.esp_crypto_alg = CRYPTO_ALGOS[crypto]

        if integ not in AUTH_ALGOS:
            raise TypeError("unsupported auth algo %r" % integ)
        self.esp_integ = None if integ == "NULL" else integ
        self.esp_integ_alg = AUTH_ALGOS[integ]

    def crypto_attr(self, crypto, key_len):
        if crypto in ["AES-CBC", "AES-CTR", "AES-GCM-16ICV", "CHACHA20-POLY1305"]:
            return (0x800E << 16 | key_len << 3, 12)
        if crypto == "NULL":
            return None
        raise Exception("unsupported attribute type")

    def ike_crypto_attr(self):
        return self.crypto_attr(self.ike_crypto, self.ike_crypto_key_len)

    def esp_crypto_attr(self):
        return self.crypto_attr(self.esp_crypto, self.esp_crypto_key_len)

    def encr_transform(self, crypto, tr_attr):
        kwargs = {
            "transform_type": "Encryption",
            "transform_id": ENCR_TRANSFORM_IDS.get(crypto, crypto),
        }
        if tr_attr is not None:
            kwargs["length"] = tr_attr[1]
            kwargs["key_length"] = tr_attr[0]
        return ikev2.IKEv2_payload_Transform(**kwargs)

    def integ_transform(self, integ):
        if integ is None:
            return None
        return ikev2.IKEv2_payload_Transform(
            transform_type="Integrity",
            transform_id=INTEG_TRANSFORM_IDS.get(integ, integ),
        )

    def compute_nat_sha1(self, ip, port, rspi=None):
        if rspi is None:
            rspi = self.rspi
        data = self.ispi + rspi + ip + (port).to_bytes(2, "big")
        digest = hashes.Hash(hashes.SHA1(), backend=default_backend())
        digest.update(data)
        return digest.finalize()

    def clone(self, test, **kwargs):
        if "spi" not in kwargs:
            kwargs["spi"] = self.ispi if self.is_initiator else self.rspi
        if "nonce" not in kwargs:
            kwargs["nonce"] = self.i_nonce if self.is_initiator else self.r_nonce
        if self.child_sas:
            if "local_ts" not in kwargs:
                kwargs["local_ts"] = self.child_sas[0].local_ts
            if "remote_ts" not in kwargs:
                kwargs["remote_ts"] = self.child_sas[0].remote_ts
        sa = type(self)(
            test,
            is_initiator=self.is_initiator,
            i_id=self.i_id,
            r_id=self.r_id,
            id_type=self.id_type,
            auth_data=self.raw_auth_data,
            auth_method=self.auth_method,
            priv_key=self.priv_key,
            i_natt=self.i_natt,
            r_natt=self.r_natt,
            udp_encap=self.udp_encap,
            **kwargs,
        )
        if sa.is_initiator:
            sa.set_ike_props(
                crypto=self.ike_crypto,
                crypto_key_len=self.ike_crypto_key_len,
                integ=self.ike_integ,
                prf=self.ike_prf,
                dh=self.ike_dh,
            )
            sa.set_esp_props(
                crypto=self.esp_crypto,
                crypto_key_len=self.esp_crypto_key_len,
                integ=self.esp_integ,
            )
        return sa


def is_sa_init_or_misc(p):
    return is_ipv6_misc(p) or (
        ikev2.IKEv2 in p and p[ikev2.IKEv2].exch_type == 34  # IKE_SA_INIT
    )


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class IkePeer(VppTestCase):
    """common class for initiator and responder"""

    # peer requests transport mode with N(USE_TRANSPORT_MODE)
    use_transport_mode = False
    # protect a GRE interface instead of the automatically created ipip one
    gre_tunnel = False
    # VPP sends its certificate in a CERT payload, RFC 7296 section 3.6
    send_local_cert = False
    local_cert = None
    # DER of the certificates the test sends, end entity first
    test_certs = ()
    # VPP sends a request again, unchanged, when it gets no response within
    # IKEV2_REQ_TIMEOUT seconds, see ikev2.c
    req_timeout = 1.0

    @staticmethod
    def ike_request(p: Packet) -> bytes | None:
        """The IKE request in p, from its header on, or None if p carries no
        IKE request. On UDP port 4500 a Non-ESP Marker of four zero octets
        precedes the IKE header, other packets there are ESP, RFC 7296
        section 2.23."""
        if UDP not in p:
            return None
        data = bytes(p[UDP].payload)
        if 4500 in (p[UDP].sport, p[UDP].dport):
            if data[:4] != b"\x00" * 4:
                return None
            data = data[4:]
        # IKE header: version 2.0 in octet 17, Response flag in octet 19
        if len(data) < 28 or data[17] != 0x20 or data[19] & 0x20:
            return None
        return data

    def is_resent_request(self, p: Packet) -> bool:
        """An unchanged copy of a request of VPP, captured more than 0.9 *
        req_timeout after the copy before it: VPP sends a request with no
        response again, and a test slower than that sees it. A copy sent
        sooner is not one. The answer is the same each time get_capture()
        reads the pcap again."""
        req = self.ike_request(p)
        if req is None:
            return False
        t = float(p.time)
        times = self.vpp_requests.setdefault(req, set())
        times.add(t)
        earlier = [x for x in times if x < t]
        return bool(earlier) and t - max(earlier) > 0.9 * self.req_timeout

    def skip_in_capture(self, p: Packet) -> bool:
        """the filter of get_vpp_capture() and send_and_expect_vpp()"""
        return is_ipv6_misc(p) or self.is_resent_request(p)

    def get_vpp_capture(
        self, count: int = 1, timeout: float | None = None
    ) -> PacketList:
        """pg0.get_capture() without the requests that VPP sent again"""
        return self.pg0.get_capture(
            count, timeout=timeout, filter_out_fn=self.skip_in_capture
        )

    def send_and_expect_vpp(self, packet: Packet) -> PacketList:
        """send_and_expect() on pg0 without the requests that VPP sent again"""
        return self.send_and_expect(
            self.pg0, packet, self.pg0, filter_out_fn=self.skip_in_capture
        )

    def cert_payloads(self, next_payload):
        """the CERT payloads of the test, followed by next_payload"""
        certs = None
        for i, der in enumerate(self.test_certs):
            last = i + 1 == len(self.test_certs)
            c = ikev2.IKEv2_payload_CERT_STR(
                next_payload=next_payload if last else "CERT",
                cert_type=4,  # X.509 Certificate - Signature
                cert_data=der,
            )
            certs = c if certs is None else certs / c
        return certs

    def skip_local_cert(self, next_payload, rest):
        """checks the CERT payload of VPP if expected, returns what follows"""
        if not self.local_cert:
            self.assertNotEqual(next_payload, 37)  # CERT
            return next_payload, rest
        self.assertEqual(next_payload, 37)  # CERT
        length = int.from_bytes(rest[2:4], "big")
        self.assertEqual(rest[4], 4)  # X.509 Certificate - Signature
        self.assertEqual(rest[5:length], self.local_cert)
        return rest[0], rest[length:]

    @staticmethod
    def has_notify(ike, plain, notify_type):
        # walk the generic payload headers (RFC 7296 section 3.2): scapy
        # does not account for the SPI of N(REKEY_SA) and misparses the
        # payloads that follow it
        np, off = ike[ikev2.IKEv2_payload_Encrypted].next_payload, 0
        while np != 0 and off + 8 <= len(plain):
            length = int.from_bytes(plain[off + 2 : off + 4], "big")
            ntype = int.from_bytes(plain[off + 6 : off + 8], "big")
            if np == 41 and ntype == notify_type:
                return True
            if length < 4:
                break
            np, off = plain[off], off + length
        return False

    def last_notify(self, notify_type):
        n = ikev2.IKEv2_payload_Notify(type=notify_type)
        if self.use_transport_mode:
            n.next_payload = "Notify"
            n = n / ikev2.IKEv2_payload_Notify(type=USE_TRANSPORT_MODE)
        return n

    def transport_mode_on_wire(self):
        # ESP on ipip is tunnel mode on the wire; UDP encapsulation installs
        # a tunnel mode SA
        return self.gre_tunnel and not (self.sa.udp_encap or self.sa.natt)

    def expect_transport_mode_resp(self):
        return self.use_transport_mode and self.transport_mode_on_wire()

    def config_gre_tunnel(self):
        gre = VppGreInterface(self, self.pg0.local_ip4, self.pg0.remote_ip4)
        gre.add_vpp_config()
        gre.admin_up()
        self.p.set_tunnel_interface(gre.sw_if_index)
        self.gre_if = gre

    @staticmethod
    def find_notify_payload(packet, notify_type):
        n = packet.getlayer(ikev2.IKEv2_payload_Notify)
        while isinstance(n, ikev2.IKEv2_payload_Notify):
            if n.type == notify_type:
                return n
            n = n.payload
        return None

    # the scheme VPP signs method 14 with for a peer listing SHA2-256: an
    # rsa-sig profile RSASSA-PKCS1-v1_5, which peers without RSASSA-PSS
    # verify, a digital-signature profile RSASSA-PSS, RFC 8247 section 3.2
    vpp_sig_algid = SHA256_WITH_RSA

    def verify_vpp_digital_signature(self, auth, signed):
        """auth: AUTH payload of VPP, signed: the octets of RFC 7296 2.15."""
        self.assertEqual(auth.auth_type, 14)
        # RFC 7427 section 3: length octet, AlgorithmIdentifier, signature
        algid_len = auth.load[0]
        algid = auth.load[1 : 1 + algid_len]
        self.assertEqual(algid, self.vpp_sig_algid)
        certs = os.path.join(config.vpp_ws_dir, "src/plugins/ikev2/test/certs")
        with open(os.path.join(certs, "server-key.pem"), "rb") as f:
            public_key = load_pem_private_key(f.read(), None).public_key()
        pad, md = SIGNATURE_SCHEMES[algid]
        # raises InvalidSignature on mismatch
        public_key.verify(auth.load[1 + algid_len :], signed, pad, md)

    @classmethod
    def setUpClass(cls):
        import scapy.contrib.ikev2 as _ikev2

        globals()["ikev2"] = _ikev2
        super(IkePeer, cls).setUpClass()
        cls.create_pg_interfaces(range(2))
        for i in cls.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()

    @classmethod
    def tearDownClass(cls):
        super(IkePeer, cls).tearDownClass()

    def tearDown(self):
        if self.gre_tunnel:
            # delete the SAs before super().tearDown() removes the registered
            # GRE interface they protect
            self.delete_sas()
            super(IkePeer, self).tearDown()
            return
        super(IkePeer, self).tearDown()
        self.delete_sas()

    def delete_sas(self):
        if self.del_sa_from_responder:
            self.initiate_del_sa_from_responder()
        else:
            self.initiate_del_sa_from_initiator()
        r = self.vapi.ikev2_sa_dump()
        self.assertEqual(len(r), 0)
        r = self.vapi.ikev2_sa_v2_dump()
        self.assertEqual(len(r), 0)
        sas = self.vapi.ipsec_sa_dump()
        self.assertEqual(len(sas), 0)
        self.p.remove_vpp_config()
        self.assertIsNone(self.p.query_vpp_config())

    def setUp(self):
        super(IkePeer, self).setUp()
        # capture times of the copies of each request of VPP
        self.vpp_requests = {}
        self.config_tc()
        if self.gre_tunnel:
            self.config_gre_tunnel()
        self.p.add_vpp_config()
        self.assertIsNotNone(self.p.query_vpp_config())
        if self.sa.is_initiator:
            self.sa.generate_dh_data()
        self.vapi.cli("event-lo clear")

    def assert_counter(self, count, name, version="ip4"):
        node_name = "/err/ikev2-%s/" % version + name
        self.assertEqual(count, self.statistics.get_err_counter(node_name))

    def create_rekey_request(self, kex=False, rekey_notify=True, rekey_spi=None):
        sa, first_payload = self.generate_auth_payload(
            is_rekey=True, kex=kex, rekey_notify=rekey_notify, rekey_spi=rekey_spi
        )
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="CREATE_CHILD_SA",
        )

        ike_msg = self.encrypt_ike_msg(header, sa, first_payload)
        return self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )

    def create_sa_rekey_request(self, **kwargs):
        sa = self.generate_sa_init_payload(**kwargs)
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="CREATE_CHILD_SA",
        )
        ike_msg = self.encrypt_ike_msg(header, sa, "SA")
        return self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )

    def create_empty_request(self):
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator" if self.sa.is_initiator else 0,
            exch_type="INFORMATIONAL",
            next_payload="Encrypted",
        )

        msg = self.encrypt_ike_msg(header, b"", None)
        return self.create_packet(
            self.pg0, msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )

    def create_packet(
        self, src_if, msg, sport=500, dport=500, natt=False, use_ip6=False
    ):
        if use_ip6:
            src_ip = src_if.remote_ip6
            dst_ip = src_if.local_ip6
            ip_layer = IPv6
        else:
            src_ip = src_if.remote_ip4
            dst_ip = src_if.local_ip4
            ip_layer = IP
        res = (
            Ether(dst=src_if.local_mac, src=src_if.remote_mac)
            / ip_layer(src=src_ip, dst=dst_ip)
            / UDP(sport=sport, dport=dport)
        )
        if natt:
            # insert non ESP marker
            res = res / Raw(b"\x00" * 4)
        return res / msg

    def verify_udp(self, udp):
        self.assertEqual(udp.sport, self.sa.sport)
        self.assertEqual(udp.dport, self.sa.dport)

    def send_expect_old_child_delete(self, packet, old_spi):
        """RFC 7296 section 2.8: VPP, which initiated the Child SA rekey,
        deletes the old Child SA once the new one is installed"""
        ih = self.get_ike_header(self.send_and_expect_vpp(packet)[0])
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        self.assertNotIn("Response", ih.flags)
        delete = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(delete.proto, 3)  # ESP
        self.assertEqual(delete.SPIs, old_spi)
        return ih

    def verify_udp6_checksum(self, packet):
        """UDP over IPv6 always has a checksum, RFC 8200 section 8.1"""
        if IPv6 not in packet or UDP not in packet:
            return
        chksum = packet[UDP].chksum
        self.assertNotEqual(chksum, 0)
        ip = packet[IPv6].copy()
        del ip[UDP].chksum
        self.assertEqual(IPv6(raw(ip))[UDP].chksum, chksum)

    def get_ike_header(self, packet):
        self.verify_udp6_checksum(packet)
        try:
            ih = packet[ikev2.IKEv2]
            ih = self.verify_and_remove_non_esp_marker(ih)
        except IndexError as e:
            # this is a workaround for getting IKEv2 layer as both ikev2 and
            # ipsec register for port 4500
            esp = packet[ESP]
            ih = self.verify_and_remove_non_esp_marker(esp)
        self.assertEqual(ih.version, 0x20)
        self.assertNotIn("Version", ih.flags)
        return ih

    def verify_and_remove_non_esp_marker(self, packet):
        if self.sa.natt:
            # if we are in nat traversal mode check for non esp marker
            # and remove it
            data = raw(packet)
            self.assertEqual(data[:4], b"\x00" * 4)
            return ikev2.IKEv2(data[4:])
        else:
            return packet

    def encrypt_ike_msg(self, header, plain, first_payload):
        if self.sa.ike_crypto in AEAD_CRYPTOS:
            data = self.sa.ike_crypto_alg.pad(raw(plain))
            plen = (
                len(data)
                + GCM_IV_SIZE
                + GCM_ICV_SIZE
                + len(ikev2.IKEv2_payload_Encrypted())
            )
            tlen = plen + len(ikev2.IKEv2())

            # prepare aad data
            sk_p = ikev2.IKEv2_payload_Encrypted(
                next_payload=first_payload, length=plen
            )
            header.length = tlen
            res = header / sk_p
            encr = self.sa.encrypt(raw(plain), raw(res))
            sk_p = ikev2.IKEv2_payload_Encrypted(
                next_payload=first_payload, length=plen, load=encr
            )
            res = header / sk_p
        else:
            encr = self.sa.encrypt(raw(plain))
            trunc_len = self.sa.ike_integ_alg.trunc_len
            plen = len(encr) + len(ikev2.IKEv2_payload_Encrypted()) + trunc_len
            tlen = plen + len(ikev2.IKEv2())

            sk_p = ikev2.IKEv2_payload_Encrypted(
                next_payload=first_payload, length=plen, load=encr
            )
            header.length = tlen
            res = header / sk_p

            integ_data = raw(res)
            hmac_data = self.sa.compute_hmac(self.sa.my_authkey, integ_data)
            res = res / Raw(hmac_data[:trunc_len])
        assert len(res) == tlen
        return res

    def verify_udp_encap(self, ipsec_sa):
        e = VppEnum.vl_api_ipsec_sad_flags_t
        if self.sa.udp_encap or self.sa.natt:
            self.assertIn(e.IPSEC_API_SAD_FLAG_UDP_ENCAP, ipsec_sa.flags)
        else:
            self.assertNotIn(e.IPSEC_API_SAD_FLAG_UDP_ENCAP, ipsec_sa.flags)

    def verify_tunnel_flag(self, ipsec_sa):
        e = VppEnum.vl_api_ipsec_sad_flags_t
        # tunnel mode: UDP encapsulation, or GRE without transport mode
        if self.sa.udp_encap or (
            self.gre_tunnel and (self.sa.natt or not self.use_transport_mode)
        ):
            self.assertIn(e.IPSEC_API_SAD_FLAG_IS_TUNNEL, ipsec_sa.flags)
        else:
            self.assertNotIn(e.IPSEC_API_SAD_FLAG_IS_TUNNEL, ipsec_sa.flags)

    def verify_ipsec_sas(self, is_rekey=False, sa_count=None):
        sas = self.vapi.ipsec_sa_dump()
        if sa_count is None:
            if is_rekey:
                # after rekey there is a short period of time in which old
                # inbound SA is still present
                sa_count = 3
            else:
                sa_count = 2
        self.assertEqual(len(sas), sa_count)
        c = self.sa.child_sas[0]
        inbound = VppEnum.vl_api_ipsec_sad_flags_t.IPSEC_API_SAD_FLAG_IS_INBOUND
        sa0 = next(
            sa.entry
            for sa in sas
            if sa.entry.spi == int.from_bytes(c.ispi, "big")
            and bool(sa.entry.flags & inbound) != self.sa.is_initiator
        )
        sa1 = next(
            sa.entry
            for sa in sas
            if sa.entry.spi == int.from_bytes(c.rspi, "big")
            and bool(sa.entry.flags & inbound) == self.sa.is_initiator
        )

        self.verify_udp_encap(sa0)
        self.verify_udp_encap(sa1)
        self.verify_tunnel_flag(sa0)
        self.verify_tunnel_flag(sa1)
        vpp_crypto_alg = self.vpp_enums[self.sa.vpp_esp_cypto_alg]
        self.assertEqual(sa0.crypto_algorithm, vpp_crypto_alg)
        self.assertEqual(sa1.crypto_algorithm, vpp_crypto_alg)

        if self.sa.esp_integ is None or self.sa.esp_integ in GMAC_INTEG_ALGOS:
            vpp_integ_alg = 0
        else:
            vpp_integ_alg = self.vpp_enums[self.sa.esp_integ]
        self.assertEqual(sa0.integrity_algorithm, vpp_integ_alg)
        self.assertEqual(sa1.integrity_algorithm, vpp_integ_alg)

        # verify crypto keys
        if self.sa.esp_integ in GMAC_INTEG_ALGOS:
            self.assertEqual(sa0.crypto_key.length, len(c.sk_ar))
            self.assertEqual(sa1.crypto_key.length, len(c.sk_ai))
            self.assertEqual(sa0.crypto_key.data[: len(c.sk_ar)], c.sk_ar)
            self.assertEqual(sa1.crypto_key.data[: len(c.sk_ai)], c.sk_ai)
        else:
            self.assertEqual(sa0.crypto_key.length, len(c.sk_er))
            self.assertEqual(sa1.crypto_key.length, len(c.sk_ei))
            self.assertEqual(sa0.crypto_key.data[: len(c.sk_er)], c.sk_er)
            self.assertEqual(sa1.crypto_key.data[: len(c.sk_ei)], c.sk_ei)

        # verify integ keys
        if self.sa.esp_integ in GMAC_INTEG_ALGOS:
            self.assertEqual(sa0.salt.to_bytes(4, "little"), c.salt_er)
            self.assertEqual(sa1.salt.to_bytes(4, "little"), c.salt_ei)
        elif vpp_integ_alg:
            self.assertEqual(sa0.integrity_key.length, len(c.sk_ar))
            self.assertEqual(sa1.integrity_key.length, len(c.sk_ai))
            self.assertEqual(sa0.integrity_key.data[: len(c.sk_ar)], c.sk_ar)
            self.assertEqual(sa1.integrity_key.data[: len(c.sk_ai)], c.sk_ai)
        elif self.sa.esp_crypto == "AES-CTR":
            self.assertEqual(sa0.salt.to_bytes(4, "little"), c.salt_er)
            self.assertEqual(sa1.salt.to_bytes(4, "little"), c.salt_ei)
        else:
            self.assertEqual(sa0.salt.to_bytes(4, "little"), c.salt_er)
            self.assertEqual(sa1.salt.to_bytes(4, "little"), c.salt_ei)

    def verify_keymat(self, api_keys, keys, name):
        km = getattr(keys, name)
        api_km = getattr(api_keys, name)
        api_km_len = getattr(api_keys, name + "_len")
        self.assertEqual(len(km), api_km_len)
        self.assertEqual(km, api_km[:api_km_len])

    def verify_id(self, api_id, exp_id):
        self.assertEqual(api_id.type, IDType.value(exp_id.type))
        self.assertEqual(api_id.data_len, exp_id.data_len)
        self.assertEqual(bytes(api_id.data, "ascii"), exp_id.type)

    def verify_ike_sas(self, is_rekey=False):
        r = self.vapi.ikev2_sa_dump()
        if is_rekey:
            sa_count = 2
            sa = r[1].sa
        else:
            sa_count = 1
            sa = r[0].sa
        self.assertEqual(len(r), sa_count)
        self.assertEqual(self.sa.ispi, (sa.ispi).to_bytes(8, "big"))
        self.assertEqual(self.sa.rspi, (sa.rspi).to_bytes(8, "big"))
        if self.ip6:
            if self.sa.is_initiator:
                self.assertEqual(sa.iaddr, IPv6Address(self.pg0.remote_ip6))
                self.assertEqual(sa.raddr, IPv6Address(self.pg0.local_ip6))
            else:
                self.assertEqual(sa.iaddr, IPv6Address(self.pg0.local_ip6))
                self.assertEqual(sa.raddr, IPv6Address(self.pg0.remote_ip6))
        else:
            if self.sa.is_initiator:
                self.assertEqual(sa.iaddr, IPv4Address(self.pg0.remote_ip4))
                self.assertEqual(sa.raddr, IPv4Address(self.pg0.local_ip4))
            else:
                self.assertEqual(sa.iaddr, IPv4Address(self.pg0.local_ip4))
                self.assertEqual(sa.raddr, IPv4Address(self.pg0.remote_ip4))
        self.verify_keymat(sa.keys, self.sa, "sk_d")
        self.verify_keymat(sa.keys, self.sa, "sk_ai")
        self.verify_keymat(sa.keys, self.sa, "sk_ar")
        self.verify_keymat(sa.keys, self.sa, "sk_ei")
        self.verify_keymat(sa.keys, self.sa, "sk_er")
        self.verify_keymat(sa.keys, self.sa, "sk_pi")
        self.verify_keymat(sa.keys, self.sa, "sk_pr")

        self.assertEqual(sa.i_id.type, self.sa.id_type)
        self.assertEqual(sa.r_id.type, self.sa.id_type)
        self.assertEqual(sa.i_id.data_len, len(self.sa.i_id))
        self.assertEqual(sa.r_id.data_len, len(self.idr))
        self.assertEqual(bytes(sa.i_id.data, "ascii"), self.sa.i_id)
        self.assertEqual(bytes(sa.r_id.data, "ascii"), self.idr)

        n = self.vapi.ikev2_nonce_get(is_initiator=True, sa_index=sa.sa_index)
        self.verify_nonce(n, self.sa.i_nonce)
        n = self.vapi.ikev2_nonce_get(is_initiator=False, sa_index=sa.sa_index)
        self.verify_nonce(n, self.sa.r_nonce)

        r = self.vapi.ikev2_child_sa_dump(sa_index=sa.sa_index)
        if is_rekey:
            self.assertEqual(len(r), 0)
            return

        self.assertEqual(len(r), 1)
        csa = r[0].child_sa
        self.assertEqual(csa.sa_index, sa.sa_index)
        c = self.sa.child_sas[0]
        if hasattr(c, "sk_ai"):
            self.verify_keymat(csa.keys, c, "sk_ai")
            self.verify_keymat(csa.keys, c, "sk_ar")
        self.verify_keymat(csa.keys, c, "sk_ei")
        self.verify_keymat(csa.keys, c, "sk_er")
        self.assertEqual(csa.i_spi.to_bytes(4, "big"), c.ispi)
        self.assertEqual(csa.r_spi.to_bytes(4, "big"), c.rspi)

        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        tsi = tsi[0]
        tsr = tsr[0]
        r = self.vapi.ikev2_traffic_selector_dump(
            is_initiator=True, sa_index=sa.sa_index, child_sa_index=csa.child_sa_index
        )
        self.assertEqual(len(r), 1)
        ts = r[0].ts
        self.verify_ts(r[0].ts, tsi[0], True)

        r = self.vapi.ikev2_traffic_selector_dump(
            is_initiator=False, sa_index=sa.sa_index, child_sa_index=csa.child_sa_index
        )
        self.assertEqual(len(r), 1)
        self.verify_ts(r[0].ts, tsr[0], False)

    def verify_ike_sas_v2(self):
        r = self.vapi.ikev2_sa_v2_dump()
        self.assertEqual(len(r), 1)
        sa = r[0].sa
        self.assertEqual(self.p.profile_name, sa.profile_name)
        self.assertEqual(self.sa.ispi, (sa.ispi).to_bytes(8, "big"))
        self.assertEqual(self.sa.rspi, (sa.rspi).to_bytes(8, "big"))
        if self.ip6:
            if self.sa.is_initiator:
                self.assertEqual(sa.iaddr, IPv6Address(self.pg0.remote_ip6))
                self.assertEqual(sa.raddr, IPv6Address(self.pg0.local_ip6))
            else:
                self.assertEqual(sa.iaddr, IPv6Address(self.pg0.local_ip6))
                self.assertEqual(sa.raddr, IPv6Address(self.pg0.remote_ip6))
        else:
            if self.sa.is_initiator:
                self.assertEqual(sa.iaddr, IPv4Address(self.pg0.remote_ip4))
                self.assertEqual(sa.raddr, IPv4Address(self.pg0.local_ip4))
            else:
                self.assertEqual(sa.iaddr, IPv4Address(self.pg0.local_ip4))
                self.assertEqual(sa.raddr, IPv4Address(self.pg0.remote_ip4))
        self.verify_keymat(sa.keys, self.sa, "sk_d")
        self.verify_keymat(sa.keys, self.sa, "sk_ai")
        self.verify_keymat(sa.keys, self.sa, "sk_ar")
        self.verify_keymat(sa.keys, self.sa, "sk_ei")
        self.verify_keymat(sa.keys, self.sa, "sk_er")
        self.verify_keymat(sa.keys, self.sa, "sk_pi")
        self.verify_keymat(sa.keys, self.sa, "sk_pr")

        self.assertEqual(sa.i_id.type, self.sa.id_type)
        self.assertEqual(sa.r_id.type, self.sa.id_type)
        self.assertEqual(sa.i_id.data_len, len(self.sa.i_id))
        self.assertEqual(sa.r_id.data_len, len(self.idr))
        self.assertEqual(bytes(sa.i_id.data, "ascii"), self.sa.i_id)
        self.assertEqual(bytes(sa.r_id.data, "ascii"), self.idr)

        r = self.vapi.ikev2_child_sa_dump(sa_index=sa.sa_index)
        self.assertEqual(len(r), 1)
        csa = r[0].child_sa
        self.assertEqual(csa.sa_index, sa.sa_index)
        c = self.sa.child_sas[0]
        if hasattr(c, "sk_ai"):
            self.verify_keymat(csa.keys, c, "sk_ai")
            self.verify_keymat(csa.keys, c, "sk_ar")
        self.verify_keymat(csa.keys, c, "sk_ei")
        self.verify_keymat(csa.keys, c, "sk_er")
        self.assertEqual(csa.i_spi.to_bytes(4, "big"), c.ispi)
        self.assertEqual(csa.r_spi.to_bytes(4, "big"), c.rspi)

        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        tsi = tsi[0]
        tsr = tsr[0]
        r = self.vapi.ikev2_traffic_selector_dump(
            is_initiator=True, sa_index=sa.sa_index, child_sa_index=csa.child_sa_index
        )
        self.assertEqual(len(r), 1)
        ts = r[0].ts
        self.verify_ts(r[0].ts, tsi[0], True)

        r = self.vapi.ikev2_traffic_selector_dump(
            is_initiator=False, sa_index=sa.sa_index, child_sa_index=csa.child_sa_index
        )
        self.assertEqual(len(r), 1)
        self.verify_ts(r[0].ts, tsr[0], False)

        n = self.vapi.ikev2_nonce_get(is_initiator=True, sa_index=sa.sa_index)
        self.verify_nonce(n, self.sa.i_nonce)
        n = self.vapi.ikev2_nonce_get(is_initiator=False, sa_index=sa.sa_index)
        self.verify_nonce(n, self.sa.r_nonce)

    def verify_nonce(self, api_nonce, nonce):
        self.assertEqual(api_nonce.data_len, len(nonce))
        self.assertEqual(api_nonce.nonce, nonce)

    def verify_ts(self, api_ts, ts, is_initiator):
        if is_initiator:
            self.assertTrue(api_ts.is_local)
        else:
            self.assertFalse(api_ts.is_local)

        if self.p.ts_is_ip4:
            self.assertEqual(api_ts.start_addr, IPv4Address(ts.starting_address_v4))
            self.assertEqual(api_ts.end_addr, IPv4Address(ts.ending_address_v4))
        else:
            self.assertEqual(api_ts.start_addr, IPv6Address(ts.starting_address_v6))
            self.assertEqual(api_ts.end_addr, IPv6Address(ts.ending_address_v6))
        self.assertEqual(api_ts.start_port, ts.start_port)
        self.assertEqual(api_ts.end_port, ts.end_port)
        self.assertEqual(api_ts.protocol_id, ts.IP_protocol_ID)


class TemplateInitiator(IkePeer):
    """initiator test template"""

    def initiate_del_sa_from_initiator(self):
        ispi = int.from_bytes(self.sa.ispi, "little")
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_del_ike_sa(ispi=ispi)
        capture = self.get_vpp_capture()
        ih = self.get_ike_header(capture[0])
        self.assertNotIn("Response", ih.flags)
        self.assertIn("Initiator", ih.flags)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        plain = self.sa.hmac_and_decrypt(ih)
        d = ikev2.IKEv2_payload_Delete(plain)
        self.assertEqual(d.proto, 1)  # proto=IKEv2
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Response",
            exch_type="INFORMATIONAL",
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, b"", None)
        self.send_and_assert_no_replies(self.pg0, resp)

    def verify_del_sa(self, packet):
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.id, self.sa.msg_id)
        self.assertEqual(ih.exch_type, 37)  # exchange informational
        self.assertIn("Response", ih.flags)
        self.assertIn("Initiator", ih.flags)
        plain = self.sa.hmac_and_decrypt(ih)
        self.assertEqual(plain, b"")

    def initiate_del_sa_from_responder(self):
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            exch_type="INFORMATIONAL",
            id=self.sa.new_msg_id(),
        )
        del_sa = ikev2.IKEv2_payload_Delete(proto="IKEv2")
        ike_msg = self.encrypt_ike_msg(header, del_sa, "Delete")
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        # VPP sets up the IKE SA of its profile again, see
        # TestInitiatorPeerDeleteReinit
        capture = self.pg0.get_capture(1, filter_out_fn=is_sa_init_or_misc)
        self.verify_del_sa(capture[0])

    def verify_nat_detection(self, packet):
        if self.ip6:
            iph = packet[IPv6]
        else:
            iph = packet[IP]
        udp = packet[UDP]

        # NAT_DETECTION_SOURCE_IP
        s = self.find_notify_payload(packet, 16388)
        self.assertIsNotNone(s)
        src_sha = self.sa.compute_nat_sha1(
            inet_pton(socket.AF_INET, iph.src), udp.sport, b"\x00" * 8
        )
        self.assertEqual(s.load, src_sha)

        # NAT_DETECTION_DESTINATION_IP
        s = self.find_notify_payload(packet, 16389)
        self.assertIsNotNone(s)
        dst_sha = self.sa.compute_nat_sha1(
            inet_pton(socket.AF_INET, iph.dst), udp.dport, b"\x00" * 8
        )
        self.assertEqual(s.load, dst_sha)

    def verify_sa_init_request(self, packet):
        udp = packet[UDP]
        self.sa.dport = udp.sport
        ih = packet[ikev2.IKEv2]
        self.sa.init_req_packet = ih
        self.assertNotEqual(ih.init_SPI, 8 * b"\x00")
        self.assertEqual(ih.exch_type, 34)  # SA_INIT
        self.sa.ispi = ih.init_SPI
        self.assertEqual(ih.resp_SPI, 8 * b"\x00")
        self.assertIn("Initiator", ih.flags)
        self.assertNotIn("Response", ih.flags)
        self.sa.i_nonce = ih[ikev2.IKEv2_payload_Nonce].load
        self.sa.i_dh_data = ih[ikev2.IKEv2_payload_KE].load

        prop = packet[ikev2.IKEv2_payload_Proposal]
        self.assertEqual(prop.proto, 1)  # proto = ikev2
        self.assertEqual(prop.proposal, 1)
        self.assertEqual(prop.trans[0].transform_type, 1)  # encryption
        self.assertEqual(
            prop.trans[0].transform_id, self.p.ike_transforms["crypto_alg"]
        )
        self.assertEqual(prop.trans[1].transform_type, 2)  # prf
        self.assertEqual(
            prop.trans[1].transform_id, self.p.ike_transforms.get("prf_alg", 5)
        )
        self.assertEqual(prop.trans[2].transform_type, 4)  # dh
        self.assertEqual(prop.trans[2].transform_id, self.p.ike_transforms["dh_group"])

        self.verify_nat_detection(packet)
        # SIGNATURE_HASH_ALGORITHMS announces the Digital Signature
        # authentication method (RFC 7427): only a certificate profile
        # sends it, and it never lists SHA-1
        notify = self.find_notify_payload(packet, 16431)
        if self.sa.auth_method == "rsa-sig":
            self.assertEqual(notify.load, b"\x00\x02\x00\x03\x00\x04")
            self.sa.peer_sig_hashes = notify.load
        else:
            self.assertIsNone(notify)
        self.sa.vpp_init_req = ih
        self.sa.set_ike_props(
            crypto="AES-GCM-16ICV",
            crypto_key_len=32,
            integ="NULL",
            prf="PRF_HMAC_SHA2_256",
            dh=DH_GROUP_IDS[prop.trans[2].transform_id],
        )
        self.sa.set_esp_props(crypto="AES-CBC", crypto_key_len=32, integ="SHA2-256-128")
        self.sa.generate_dh_data()
        self.sa.complete_dh_data()
        self.sa.calc_keys()

    def update_esp_transforms(self, trans, sa):
        while trans:
            if trans.transform_type == 1:  # ecryption
                sa.esp_crypto = CRYPTO_IDS[trans.transform_id]
            elif trans.transform_type == 3:  # integrity
                sa.esp_integ = INTEG_IDS[trans.transform_id]
            trans = trans.payload

    def verify_sa_auth_req(self, packet):
        udp = packet[UDP]
        self.sa.dport = udp.sport
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.exch_type, 35)  # IKE_AUTH
        self.assertIn("Initiator", ih.flags)
        self.assertNotIn("Response", ih.flags)

        udp = packet[UDP]
        self.verify_udp(udp)
        self.assertEqual(ih.id, self.sa.msg_id + 1)
        self.sa.msg_id += 1
        plain = self.sa.hmac_and_decrypt(ih)
        idi = ikev2.IKEv2_payload_IDi(plain)
        self.assertEqual(idi.load, self.sa.i_id)
        next_payload, rest = self.skip_local_cert(idi.next_payload, bytes(idi.payload))
        if self.no_idr_auth:
            self.assertEqual(next_payload, 39)  # AUTH
        else:
            idr = ikev2.IKEv2_payload_IDr(rest)
            self.assertEqual(idr.load, self.sa.r_id)
        self.assertEqual(
            self.has_notify(ih, plain, USE_TRANSPORT_MODE),
            self.transport_mode_on_wire(),
        )
        prop = idi[ikev2.IKEv2_payload_Proposal]
        c = self.sa.child_sas[0]
        c.ispi = prop.SPI
        self.update_esp_transforms(prop[ikev2.IKEv2_payload_Transform], self.sa)

    def create_init_response(self, dh_pub_key=None):
        tr_attr = self.sa.ike_crypto_attr()
        trans_nb = 3
        trans = self.sa.encr_transform(self.sa.ike_crypto, tr_attr)
        integ = self.sa.integ_transform(self.sa.ike_integ)
        if integ is not None:
            trans /= integ
            trans_nb += 1
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="PRF",
            transform_id=PRF_TRANSFORM_IDS.get(self.sa.ike_prf, self.sa.ike_prf),
        )
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="GroupDesc", transform_id=self.sa.ike_dh_id
        )
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1, proto="IKEv2", trans_nb=trans_nb, trans=trans
        )

        src_address = inet_pton(socket.AF_INET, self.pg0.remote_ip4)
        if self.sa.natt:
            dst_address = b"\x0a\x0a\x0a\x0a"
        else:
            dst_address = inet_pton(socket.AF_INET, self.pg0.local_ip4)
        src_nat = self.sa.compute_nat_sha1(src_address, self.sa.sport)
        dst_nat = self.sa.compute_nat_sha1(dst_address, self.sa.dport)

        self.sa.init_resp_packet = (
            ikev2.IKEv2(
                init_SPI=self.sa.ispi,
                resp_SPI=self.sa.rspi,
                exch_type="IKE_SA_INIT",
                flags="Response",
            )
            / ikev2.IKEv2_payload_SA(next_payload="KE", prop=props)
            / ikev2.IKEv2_payload_KE(
                next_payload="Nonce",
                group=self.sa.ike_dh_id,
                load=self.sa.my_dh_pub_key if dh_pub_key is None else dh_pub_key,
            )
            / ikev2.IKEv2_payload_Nonce(load=self.sa.r_nonce, next_payload="Notify")
            / ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_SOURCE_IP", load=src_nat, next_payload="Notify"
            )
            / ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_DESTINATION_IP", load=dst_nat
            )
        )
        if self.sa.sig_hashes is not None:
            last = self.sa.init_resp_packet.getlayer(ikev2.IKEv2_payload_Notify, 2)
            last.next_payload = "Notify"
            last.add_payload(
                ikev2.IKEv2_payload_Notify(
                    type="SIGNATURE_HASH_ALGORITHMS", load=self.sa.sig_hashes
                )
            )

        return self.create_packet(
            self.pg0,
            self.sa.init_resp_packet,
            self.sa.sport,
            self.sa.dport,
            False,
            self.ip6,
        )

    def send_init_response(self):
        ike_msg = self.create_init_response()
        self.pg_send(self.pg0, ike_msg)
        capture = self.get_vpp_capture()
        self.verify_sa_auth_req(capture[0])

    def initiate_sa_init(self):
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_sa_init(name=self.p.profile_name)

        capture = self.get_vpp_capture()
        self.verify_sa_init_request(capture[0])
        self.send_init_response()

    def send_auth_response(self):
        tr_attr = self.sa.esp_crypto_attr()
        trans_nb = 3
        trans = self.sa.encr_transform(self.sa.esp_crypto, tr_attr)
        integ = self.sa.integ_transform(self.sa.esp_integ)
        if integ is not None:
            trans /= integ
            trans_nb += 1
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="No ESN"
        )
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="ESN"
        )

        c = self.sa.child_sas[0]
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1,
            proto="ESP",
            SPIsize=4,
            SPI=c.rspi,
            trans_nb=trans_nb,
            trans=trans,
        )

        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        plain = ikev2.IKEv2_payload_IDi(
            next_payload="IDr", IDtype=self.sa.id_type, load=self.sa.i_id
        ) / ikev2.IKEv2_payload_IDr(
            next_payload="CERT" if self.test_certs else "AUTH",
            IDtype=self.sa.id_type,
            load=self.sa.r_id,
        )
        if self.test_certs:
            plain = plain / self.cert_payloads("AUTH")
        plain = (
            plain
            / ikev2.IKEv2_payload_AUTH(
                next_payload="SA",
                auth_type=self.sa.wire_auth_method,
                load=self.sa.auth_data,
            )
            / ikev2.IKEv2_payload_SA(next_payload="TSi", prop=props)
            / ikev2.IKEv2_payload_TSi(
                next_payload="TSr", number_of_TSs=len(tsi), traffic_selector=tsi
            )
            / ikev2.IKEv2_payload_TSr(
                next_payload="Notify", number_of_TSs=len(tsr), traffic_selector=tsr
            )
            / self.last_notify("INITIAL_CONTACT")
        )

        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.msg_id,
            flags="Response",
            exch_type="IKE_AUTH",
        )

        ike_msg = self.encrypt_ike_msg(header, plain, "IDi")
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg_send(self.pg0, packet)

    def test_initiator(self):
        self.initiate_sa_init()
        self.sa.auth_init()
        self.sa.calc_child_keys()
        self.send_auth_response()
        self.verify_ike_sas()
        self.verify_ike_sas_v2()


class TemplateResponder(IkePeer):
    """responder test template"""

    def initiate_del_sa_from_responder(self):
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_del_ike_sa(ispi=int.from_bytes(self.sa.ispi, "little"))
        capture = self.pg0.get_capture(1)
        ih = self.get_ike_header(capture[0])
        self.assertNotIn("Response", ih.flags)
        self.assertNotIn("Initiator", ih.flags)
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        plain = self.sa.hmac_and_decrypt(ih)
        d = ikev2.IKEv2_payload_Delete(plain)
        self.assertEqual(d.proto, 1)  # proto=IKEv2
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator+Response",
            exch_type="INFORMATIONAL",
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, b"", None)
        self.send_and_assert_no_replies(self.pg0, resp)

    def verify_del_sa(self, packet):
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.id, self.sa.msg_id)
        self.assertEqual(ih.exch_type, 37)  # exchange informational
        self.assertIn("Response", ih.flags)
        self.assertNotIn("Initiator", ih.flags)
        self.assertEqual(ih.next_payload, 46)  # Encrypted
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        plain = self.sa.hmac_and_decrypt(ih)
        self.assertEqual(plain, b"")

    def initiate_del_sa_from_initiator(self):
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator",
            exch_type="INFORMATIONAL",
            id=self.sa.new_msg_id(),
        )
        del_sa = ikev2.IKEv2_payload_Delete(proto="IKEv2")
        ike_msg = self.encrypt_ike_msg(header, del_sa, "Delete")
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        self.verify_del_sa(capture[0])

    def generate_sa_init_payload(
        self, spi=None, dh_pub_key=None, nonce=None, next_payload=None
    ):
        tr_attr = self.sa.ike_crypto_attr()
        trans_nb = 3
        trans = self.sa.encr_transform(self.sa.ike_crypto, tr_attr)
        integ = self.sa.integ_transform(self.sa.ike_integ)
        if integ is not None:
            trans /= integ
            trans_nb += 1
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="PRF",
            transform_id=PRF_TRANSFORM_IDS.get(self.sa.ike_prf, self.sa.ike_prf),
        )
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="GroupDesc", transform_id=self.sa.ike_dh_id
        )

        if spi is None:
            pargs = {}
        else:
            pargs = {"SPI": spi, "SPIsize": len(spi)}
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1,
            proto="IKEv2",
            trans_nb=trans_nb,
            trans=trans,
            **pargs,
        )

        return (
            ikev2.IKEv2_payload_SA(next_payload="KE", prop=props)
            / ikev2.IKEv2_payload_KE(
                next_payload="Nonce",
                group=self.sa.ike_dh_id,
                load=self.sa.my_dh_pub_key if dh_pub_key is None else dh_pub_key,
            )
            / ikev2.IKEv2_payload_Nonce(
                next_payload=next_payload,
                load=self.sa.i_nonce if nonce is None else nonce,
            )
        )

    def send_sa_init_req(self):
        self.sa.init_req_packet = ikev2.IKEv2(
            init_SPI=self.sa.ispi, flags="Initiator", exch_type="IKE_SA_INIT"
        ) / self.generate_sa_init_payload(next_payload=None if self.ip6 else "Notify")

        if not self.ip6:
            if self.sa.i_natt:
                src_address = b"\x0a\x0a\x0a\x01"
            else:
                src_address = inet_pton(socket.AF_INET, self.pg0.remote_ip4)

            if self.sa.r_natt:
                dst_address = b"\x0a\x0a\x0a\x0a"
            else:
                dst_address = inet_pton(socket.AF_INET, self.pg0.local_ip4)

            src_nat = self.sa.compute_nat_sha1(src_address, self.sa.sport)
            dst_nat = self.sa.compute_nat_sha1(dst_address, self.sa.dport)
            nat_src_detection = ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_SOURCE_IP", load=src_nat, next_payload="Notify"
            )
            nat_dst_detection = ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_DESTINATION_IP", load=dst_nat
            )
            if self.sa.sig_hashes is not None:
                nat_dst_detection.next_payload = "Notify"
                nat_dst_detection = nat_dst_detection / ikev2.IKEv2_payload_Notify(
                    type="SIGNATURE_HASH_ALGORITHMS", load=self.sa.sig_hashes
                )
            self.sa.init_req_packet = (
                self.sa.init_req_packet / nat_src_detection / nat_dst_detection
            )

        ike_msg = self.create_packet(
            self.pg0,
            self.sa.init_req_packet,
            self.sa.sport,
            self.sa.dport,
            self.sa.natt,
            self.ip6,
        )
        self.pg0.add_stream(ike_msg)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        self.verify_sa_init(capture[0])

    def generate_auth_payload(
        self,
        last_payload=None,
        is_rekey=False,
        kex=False,
        rekey_notify=True,
        rekey_spi=None,
    ):
        tr_attr = self.sa.esp_crypto_attr()
        last_payload = last_payload or "Notify"
        trans_nb = 3
        trans = self.sa.encr_transform(self.sa.esp_crypto, tr_attr)
        integ = self.sa.integ_transform(self.sa.esp_integ)
        if integ is not None:
            trans /= integ
            trans_nb += 1
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="No ESN"
        )
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="ESN"
        )

        if kex:
            trans_nb += 1
            trans /= ikev2.IKEv2_payload_Transform(
                transform_type="GroupDesc", transform_id=self.sa.ike_dh_id
            )

        c = self.sa.child_sas[0]
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1,
            proto="ESP",
            SPIsize=4,
            SPI=c.ispi,
            trans_nb=trans_nb,
            trans=trans,
        )

        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        plain = (
            ikev2.IKEv2_payload_AUTH(
                next_payload="SA",
                auth_type=self.sa.wire_auth_method,
                load=self.sa.auth_data,
            )
            / ikev2.IKEv2_payload_SA(next_payload="TSi", prop=props)
            / ikev2.IKEv2_payload_TSi(
                next_payload="TSr", number_of_TSs=len(tsi), traffic_selector=tsi
            )
            / ikev2.IKEv2_payload_TSr(
                next_payload=last_payload, number_of_TSs=len(tsr), traffic_selector=tsr
            )
        )

        if is_rekey:
            first_payload = "Nonce"
            if kex:
                head = ikev2.IKEv2_payload_Nonce(
                    load=self.sa.i_nonce, next_payload="KE"
                ) / ikev2.IKEv2_payload_KE(
                    group=self.sa.ike_dh_id,
                    load=self.sa.my_dh_pub_key,
                    next_payload="SA",
                )
            else:
                head = ikev2.IKEv2_payload_Nonce(
                    load=self.sa.i_nonce, next_payload="SA"
                )
            # RFC 7296 section 1.3: a CREATE_CHILD_SA request has no AUTH payload.
            # Left in, it sits where the chain announces the SA payload.
            plain = head / plain[ikev2.IKEv2_payload_SA]
            if rekey_notify:
                plain /= ikev2.IKEv2_payload_Notify(
                    type="REKEY_SA",
                    proto="ESP",
                    SPI=rekey_spi or c.ispi,
                    length=8 + len(rekey_spi or c.ispi),
                    next_payload="Notify",
                )
            plain /= self.last_notify("ESP_TFC_PADDING_NOT_SUPPORTED")
        else:
            first_payload = "IDi"
            after_idi = "AUTH" if self.no_idr_auth else "IDr"
            ids = ikev2.IKEv2_payload_IDi(
                next_payload="CERT" if self.test_certs else after_idi,
                IDtype=self.sa.id_type,
                load=self.sa.i_id,
            )
            if self.test_certs:
                ids = ids / self.cert_payloads(after_idi)
            if not self.no_idr_auth:
                ids = ids / ikev2.IKEv2_payload_IDr(
                    next_payload="AUTH", IDtype=self.sa.id_type, load=self.sa.r_id
                )
            plain = ids / plain
        return plain, first_payload

    def send_sa_auth(self):
        plain, first_payload = self.generate_auth_payload(last_payload="Notify")
        plain = plain / self.last_notify("INITIAL_CONTACT")
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="IKE_AUTH",
        )

        ike_msg = self.encrypt_ike_msg(header, plain, first_payload)
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        self.verify_sa_auth_resp(capture[0])

    def verify_sa_init(self, packet):
        ih = self.get_ike_header(packet)

        self.assertEqual(ih.id, self.sa.msg_id)
        self.assertEqual(ih.exch_type, 34)
        self.assertIn("Response", ih.flags)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertNotEqual(ih.resp_SPI, 0)
        self.sa.rspi = ih.resp_SPI
        try:
            sa = ih[ikev2.IKEv2_payload_SA]
            self.sa.r_nonce = ih[ikev2.IKEv2_payload_Nonce].load
            self.sa.r_dh_data = ih[ikev2.IKEv2_payload_KE].load
        except IndexError as e:
            self.logger.error("unexpected reply: SA/Nonce/KE payload found!")
            self.logger.error(ih.show())
            raise
        self.sa.init_resp_packet = ih
        notify = self.find_notify_payload(packet, 16431)  # SIGNATURE_HASH_ALGORITHMS
        self.sa.peer_sig_hashes = None if notify is None else notify.load
        self.sa.complete_dh_data()
        self.sa.calc_keys()
        self.sa.auth_init()

    def verify_sa_auth_resp(self, packet):
        ike = self.get_ike_header(packet)
        udp = packet[UDP]
        self.verify_udp(udp)
        self.assertEqual(ike.id, self.sa.msg_id)
        plain = self.sa.hmac_and_decrypt(ike)
        idr = ikev2.IKEv2_payload_IDr(plain)
        self.skip_local_cert(idr.next_payload, bytes(idr.payload))
        self.assertEqual(
            self.has_notify(ike, plain, USE_TRANSPORT_MODE),
            self.expect_transport_mode_resp(),
        )
        prop = idr[ikev2.IKEv2_payload_Proposal]
        self.assertEqual(prop.SPIsize, 4)
        self.sa.child_sas[0].rspi = prop.SPI
        self.sa.calc_child_keys()

    IKE_NODE_SUFFIX = "ip4"

    def verify_counters(self):
        self.assert_counter(2, "processed", self.IKE_NODE_SUFFIX)
        self.assert_counter(1, "init_sa_req", self.IKE_NODE_SUFFIX)
        self.assert_counter(1, "ike_auth_req", self.IKE_NODE_SUFFIX)

        r = self.vapi.ikev2_sa_dump()
        s = r[0].sa.stats
        self.assertEqual(1, s.n_sa_auth_req)
        self.assertEqual(1, s.n_sa_init_req)

        r = self.vapi.ikev2_sa_v2_dump()
        s = r[0].sa.stats
        self.assertEqual(1, s.n_sa_auth_req)
        self.assertEqual(1, s.n_sa_init_req)

    def test_responder(self):
        self.send_sa_init_req()
        rspi = int.from_bytes(self.sa.rspi, "big")
        commands = ("show ikev2 sa details", f"show ikev2 sa rspi {rspi:x}")
        for command in commands:
            status = self.vapi.cli(command)
            self.assertIn("profile: none\n", status)
            self.assertIn("state: SA_INIT\n", status)
        self.assertIn(f"rspi {rspi:x}", self.vapi.cli("show ikev2 sa"))
        self.send_sa_auth()
        for command in commands:
            status = self.vapi.cli(command)
            self.assertIn(f"profile: {self.p.profile_name}\n", status)
            self.assertIn("state: AUTHENTICATED\n", status)
        self.verify_ipsec_sas()
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_counters()


class Ikev2Params(object):
    def config_params(self, params={}):
        ec = VppEnum.vl_api_ipsec_crypto_alg_t
        ei = VppEnum.vl_api_ipsec_integ_alg_t
        self.vpp_enums = {
            "NULL-0": ec.IPSEC_API_CRYPTO_ALG_NONE,
            "AES-NULL-GMAC-128": ec.IPSEC_API_CRYPTO_ALG_AES_NULL_GMAC_128,
            "AES-NULL-GMAC-192": ec.IPSEC_API_CRYPTO_ALG_AES_NULL_GMAC_192,
            "AES-NULL-GMAC-256": ec.IPSEC_API_CRYPTO_ALG_AES_NULL_GMAC_256,
            "AES-CBC-128": ec.IPSEC_API_CRYPTO_ALG_AES_CBC_128,
            "AES-CBC-192": ec.IPSEC_API_CRYPTO_ALG_AES_CBC_192,
            "AES-CBC-256": ec.IPSEC_API_CRYPTO_ALG_AES_CBC_256,
            "AES-CTR-128": ec.IPSEC_API_CRYPTO_ALG_AES_CTR_128,
            "AES-CTR-192": ec.IPSEC_API_CRYPTO_ALG_AES_CTR_192,
            "AES-CTR-256": ec.IPSEC_API_CRYPTO_ALG_AES_CTR_256,
            "AES-GCM-16ICV-128": ec.IPSEC_API_CRYPTO_ALG_AES_GCM_128,
            "AES-GCM-16ICV-192": ec.IPSEC_API_CRYPTO_ALG_AES_GCM_192,
            "AES-GCM-16ICV-256": ec.IPSEC_API_CRYPTO_ALG_AES_GCM_256,
            "CHACHA20-POLY1305-256": ec.IPSEC_API_CRYPTO_ALG_CHACHA20_POLY1305,
            "HMAC-SHA1-96": ei.IPSEC_API_INTEG_ALG_SHA1_96,
            "SHA2-256-128": ei.IPSEC_API_INTEG_ALG_SHA_256_128,
            "SHA2-384-192": ei.IPSEC_API_INTEG_ALG_SHA_384_192,
            "SHA2-512-256": ei.IPSEC_API_INTEG_ALG_SHA_512_256,
        }

        dpd_disabled = True if "dpd_disabled" not in params else params["dpd_disabled"]
        if dpd_disabled:
            self.vapi.cli("ikev2 dpd disable")
        self.del_sa_from_responder = (
            False
            if "del_sa_from_responder" not in params
            else params["del_sa_from_responder"]
        )
        i_natt = False if "i_natt" not in params else params["i_natt"]
        r_natt = False if "r_natt" not in params else params["r_natt"]
        self.p = Profile(self, "pr1")
        self.ip6 = False if "ip6" not in params else params["ip6"]

        if "auth" in params and params["auth"] == "rsa-sig":
            auth_method = "rsa-sig"
            work_dir = f"{config.vpp_ws_dir}/src/plugins/ikev2/test/certs/"
            self.vapi.ikev2_set_local_key(key_file=work_dir + params["server-key"])

            client_file = work_dir + params["client-cert"]
            server_pem = open(work_dir + params["server-cert"]).read()
            client_priv = open(work_dir + params["client-key"]).read()
            client_priv = load_pem_private_key(
                str.encode(client_priv), None, default_backend()
            )
            self.peer_cert = x509.load_pem_x509_certificate(
                str.encode(server_pem), default_backend()
            )
            if self.send_local_cert:
                self.vapi.ikev2_set_local_cert(
                    cert_file=work_dir + params["server-cert"]
                )
                self.local_cert = self.peer_cert.public_bytes(Encoding.DER)
            self.p.add_auth(method="rsa-sig", data=str.encode(client_file))
            auth_data = None
        else:
            auth_data = b"$3cr3tpa$$w0rd"
            self.p.add_auth(method="shared-key", data=auth_data)
            auth_method = "shared-key"
            client_priv = None

        is_init = True if "is_initiator" not in params else params["is_initiator"]
        self.no_idr_auth = params.get("no_idr_in_auth", False)

        idr = {"id_type": "fqdn", "data": b"vpp.home"}
        idi = {"id_type": "fqdn", "data": b"roadwarrior.example.com"}
        r_id = self.idr = idr["data"]
        i_id = self.idi = idi["data"]
        if is_init:
            # scapy is initiator, VPP is responder
            self.p.add_local_id(**idr)
            self.p.add_remote_id(**idi)
            if self.no_idr_auth:
                r_id = None
        else:
            # VPP is initiator, scapy is responder
            self.p.add_local_id(**idi)
            if not self.no_idr_auth:
                self.p.add_remote_id(**idr)

        loc_ts = (
            {"start_addr": "10.10.10.0", "end_addr": "10.10.10.255"}
            if "loc_ts" not in params
            else params["loc_ts"]
        )
        rem_ts = (
            {"start_addr": "10.0.0.0", "end_addr": "10.0.0.255"}
            if "rem_ts" not in params
            else params["rem_ts"]
        )
        self.p.add_local_ts(**loc_ts)
        self.p.add_remote_ts(**rem_ts)
        if "responder" in params:
            self.p.add_responder(params["responder"])
        if "ike_transforms" in params:
            self.p.add_ike_transforms(params["ike_transforms"])
        if "esp_transforms" in params:
            self.p.add_esp_transforms(params["esp_transforms"])

        udp_encap = False if "udp_encap" not in params else params["udp_encap"]
        if udp_encap:
            self.p.set_udp_encap(True)

        if "ppk" in params:
            self.p.set_ppk(**params["ppk"])

        if "responder_hostname" in params:
            hn = params["responder_hostname"]
            self.p.add_responder_hostname(hn)

            # configure static dns record
            self.vapi.dns_name_server_add_del(
                is_ip6=0, is_add=1, server_address=IPv4Address("8.8.8.8").packed
            )
            self.vapi.dns_enable_disable(enable=1)

            cmd = "dns cache add {} {}".format(hn["hostname"], self.pg0.remote_ip4)
            self.vapi.cli(cmd)

        self.sa = IKEv2SA(
            self,
            i_id=i_id,
            r_id=r_id,
            is_initiator=is_init,
            id_type=self.p.local_id["id_type"],
            i_natt=i_natt,
            r_natt=r_natt,
            priv_key=client_priv,
            auth_method=auth_method,
            nonce=params.get("nonce"),
            auth_data=auth_data,
            udp_encap=udp_encap,
            local_ts=self.p.remote_ts,
            remote_ts=self.p.local_ts,
        )

        if is_init:
            ike_crypto = (
                ("AES-CBC", 32) if "ike-crypto" not in params else params["ike-crypto"]
            )
            ike_integ = (
                "HMAC-SHA1-96" if "ike-integ" not in params else params["ike-integ"]
            )
            ike_prf = (
                "PRF_HMAC_SHA2_256" if "ike-prf" not in params else params["ike-prf"]
            )
            ike_dh = "2048MODPgr" if "ike-dh" not in params else params["ike-dh"]

            esp_crypto = (
                ("AES-CBC", 32) if "esp-crypto" not in params else params["esp-crypto"]
            )
            esp_integ = (
                "HMAC-SHA1-96" if "esp-integ" not in params else params["esp-integ"]
            )

            self.sa.set_ike_props(
                crypto=ike_crypto[0],
                crypto_key_len=ike_crypto[1],
                integ=ike_integ,
                prf=ike_prf,
                dh=ike_dh,
            )
            self.sa.set_esp_props(
                crypto=esp_crypto[0], crypto_key_len=esp_crypto[1], integ=esp_integ
            )


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestApi(VppTestCase):
    """Test IKEV2 API"""

    @classmethod
    def setUpClass(cls):
        super(TestApi, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestApi, cls).tearDownClass()

    def tearDown(self):
        super(TestApi, self).tearDown()
        self.p1.remove_vpp_config()
        self.p2.remove_vpp_config()
        r = self.vapi.ikev2_profile_dump()
        self.assertEqual(len(r), 0)

    def configure_profile(self, cfg):
        p = Profile(self, cfg["name"])
        p.add_local_id(id_type=cfg["loc_id"][0], data=cfg["loc_id"][1])
        p.add_remote_id(id_type=cfg["rem_id"][0], data=cfg["rem_id"][1])
        p.add_local_ts(**cfg["loc_ts"])
        p.add_remote_ts(**cfg["rem_ts"])
        p.add_responder(cfg["responder"])
        p.add_ike_transforms(cfg["ike_ts"])
        p.add_esp_transforms(cfg["esp_ts"])
        p.add_auth(**cfg["auth"])
        p.set_udp_encap(cfg["udp_encap"])
        p.set_ipsec_over_udp_port(cfg["ipsec_over_udp_port"])
        if "lifetime_data" in cfg:
            p.set_lifetime_data(cfg["lifetime_data"])
        if "tun_itf" in cfg:
            p.set_tunnel_interface(cfg["tun_itf"])
        if "natt_disabled" in cfg and cfg["natt_disabled"]:
            p.disable_natt()
        p.add_vpp_config()
        return p

    def test_profile_api(self):
        """test profile dump API"""
        loc_ts4 = {
            "proto": 8,
            "start_port": 1,
            "end_port": 19,
            "start_addr": "3.3.3.2",
            "end_addr": "3.3.3.3",
        }
        rem_ts4 = {
            "proto": 9,
            "start_port": 10,
            "end_port": 119,
            "start_addr": "4.5.76.80",
            "end_addr": "2.3.4.6",
        }

        loc_ts6 = {
            "proto": 8,
            "start_port": 1,
            "end_port": 19,
            "start_addr": "ab::1",
            "end_addr": "ab::4",
        }
        rem_ts6 = {
            "proto": 9,
            "start_port": 10,
            "end_port": 119,
            "start_addr": "cd::12",
            "end_addr": "cd::13",
        }

        conf = {
            "p1": {
                "name": "p1",
                "natt_disabled": True,
                "loc_id": ("fqdn", b"vpp.home"),
                "rem_id": ("fqdn", b"roadwarrior.example.com"),
                "loc_ts": loc_ts4,
                "rem_ts": rem_ts4,
                "responder": {"sw_if_index": 0, "addr": "5.6.7.8"},
                "ike_ts": {
                    "crypto_alg": 20,
                    "crypto_key_size": 32,
                    "integ_alg": 0,
                    "dh_group": 1,
                },
                "esp_ts": {"crypto_alg": 13, "crypto_key_size": 24, "integ_alg": 2},
                "auth": {"method": "shared-key", "data": b"sharedkeydata"},
                "udp_encap": True,
                "ipsec_over_udp_port": 4501,
                "lifetime_data": {
                    "lifetime": 123,
                    "lifetime_maxdata": 20192,
                    "lifetime_jitter": 9,
                    "handover": 132,
                },
            },
            "p2": {
                "name": "p2",
                "loc_id": ("ip4-addr", b"192.168.2.1"),
                "rem_id": ("ip6-addr", b"abcd::1"),
                "loc_ts": loc_ts6,
                "rem_ts": rem_ts6,
                "responder": {"sw_if_index": 4, "addr": "def::10"},
                "ike_ts": {
                    "crypto_alg": 12,
                    "crypto_key_size": 16,
                    "integ_alg": 3,
                    "dh_group": 3,
                },
                "esp_ts": {"crypto_alg": 9, "crypto_key_size": 24, "integ_alg": 4},
                "auth": {"method": "shared-key", "data": b"sharedkeydata"},
                "udp_encap": False,
                "ipsec_over_udp_port": 4600,
                "tun_itf": 0,
            },
        }
        self.p1 = self.configure_profile(conf["p1"])
        self.p2 = self.configure_profile(conf["p2"])

        r = self.vapi.ikev2_profile_dump()
        self.assertEqual(len(r), 2)
        self.verify_profile(r[0].profile, conf["p1"])
        self.verify_profile(r[1].profile, conf["p2"])

    def verify_id(self, api_id, cfg_id):
        self.assertEqual(api_id.type, IDType.value(cfg_id[0]))
        self.assertEqual(bytes(api_id.data, "ascii"), cfg_id[1])

    def verify_ts(self, api_ts, cfg_ts):
        self.assertEqual(api_ts.protocol_id, cfg_ts["proto"])
        self.assertEqual(api_ts.start_port, cfg_ts["start_port"])
        self.assertEqual(api_ts.end_port, cfg_ts["end_port"])
        self.assertEqual(api_ts.start_addr, ip_address(text_type(cfg_ts["start_addr"])))
        self.assertEqual(api_ts.end_addr, ip_address(text_type(cfg_ts["end_addr"])))

    def verify_responder(self, api_r, cfg_r):
        self.assertEqual(api_r.sw_if_index, cfg_r["sw_if_index"])
        self.assertEqual(api_r.addr, ip_address(cfg_r["addr"]))

    def verify_transforms(self, api_ts, cfg_ts):
        self.assertEqual(api_ts.crypto_alg, cfg_ts["crypto_alg"])
        self.assertEqual(api_ts.crypto_key_size, cfg_ts["crypto_key_size"])
        self.assertEqual(api_ts.integ_alg, cfg_ts["integ_alg"])

    def verify_ike_transforms(self, api_ts, cfg_ts):
        self.verify_transforms(api_ts, cfg_ts)
        if "prf_alg" in cfg_ts:
            self.assertEqual(api_ts.prf_alg, cfg_ts["prf_alg"])
        self.assertEqual(api_ts.dh_group, cfg_ts["dh_group"])

    def verify_esp_transforms(self, api_ts, cfg_ts):
        self.verify_transforms(api_ts, cfg_ts)

    def verify_auth(self, api_auth, cfg_auth):
        self.assertEqual(api_auth.method, AuthMethod.value(cfg_auth["method"]))
        self.assertEqual(api_auth.data, cfg_auth["data"])
        self.assertEqual(api_auth.data_len, len(cfg_auth["data"]))

    def verify_lifetime_data(self, p, ld):
        self.assertEqual(p.lifetime, ld["lifetime"])
        self.assertEqual(p.lifetime_maxdata, ld["lifetime_maxdata"])
        self.assertEqual(p.lifetime_jitter, ld["lifetime_jitter"])
        self.assertEqual(p.handover, ld["handover"])

    def verify_profile(self, ap, cp):
        self.assertEqual(ap.name, cp["name"])
        self.assertEqual(ap.udp_encap, cp["udp_encap"])
        self.verify_id(ap.loc_id, cp["loc_id"])
        self.verify_id(ap.rem_id, cp["rem_id"])
        self.verify_ts(ap.loc_ts, cp["loc_ts"])
        self.verify_ts(ap.rem_ts, cp["rem_ts"])
        self.verify_responder(ap.responder, cp["responder"])
        self.verify_ike_transforms(ap.ike_ts, cp["ike_ts"])
        self.verify_esp_transforms(ap.esp_ts, cp["esp_ts"])
        self.verify_auth(ap.auth, cp["auth"])
        natt_dis = False if "natt_disabled" not in cp else cp["natt_disabled"]
        self.assertTrue(natt_dis == ap.natt_disabled)

        if "lifetime_data" in cp:
            self.verify_lifetime_data(ap, cp["lifetime_data"])
        self.assertEqual(ap.ipsec_over_udp_port, cp["ipsec_over_udp_port"])
        if "tun_itf" in cp:
            self.assertEqual(ap.tun_itf, cp["tun_itf"])
        else:
            self.assertEqual(ap.tun_itf, 0xFFFFFFFF)


class TestResponderBehindNAT(TemplateResponder, Ikev2Params):
    """test responder - responder behind NAT"""

    IKE_NODE_SUFFIX = "ip4-natt"
    vpp_worker_count = 2

    def config_tc(self):
        self.config_params({"r_natt": True})


class TestInitiatorNATT(TemplateInitiator, Ikev2Params):
    """test ikev2 initiator - NAT traversal (intitiator behind NAT)"""

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "i_natt": True,
                "is_initiator": False,  # seen from test case perspective
                # thus vpp is initiator
                "responder": {
                    "sw_if_index": self.pg0.sw_if_index,
                    "addr": self.pg0.remote_ip4,
                },
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # "aes-gcm-16"
                    "crypto_key_size": 256,
                    "dh_group": 15,  # "modp-3072"
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # "aes-cbc"
                    "crypto_key_size": 256,
                    # "hmac-sha2-256-128"
                    "integ_alg": 12,
                },
            }
        )


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestInitiatorGreAutoNATT(TestInitiatorNATT):
    """GRE protection with automatically detected initiator NAT."""

    gre_tunnel = True
    use_transport_mode = True

    def config_tc(self):
        super().config_tc()
        self.p.add_local_ts(self.pg0.local_ip4, self.pg0.local_ip4)
        self.p.add_remote_ts(self.pg0.remote_ip4, self.pg0.remote_ip4)
        child = self.sa.child_sas[0]
        child.local_ts = self.p.remote_ts
        child.remote_ts = self.p.local_ts

    def send_auth_response(self):
        child = self.sa.child_sas[0]
        if self.transport_mode_on_wire():
            original_ts = child.remote_ts
            child.remote_ts = {
                "start_addr": "10.10.10.10",
                "end_addr": "10.10.10.10",
            }
            try:
                super().send_auth_response()
            finally:
                child.remote_ts = original_ts
        else:
            self.use_transport_mode = False
            super().send_auth_response()

    def test_initiator(self):
        self.initiate_sa_init()
        self.sa.auth_init()
        self.sa.calc_child_keys()
        self.send_auth_response()
        self.assertEqual(
            len(self.vapi.ipsec_sa_dump()), 2, self.vapi.cli("show ikev2 sa")
        )
        self.verify_ipsec_sas()
        TestInitiatorRekey.rekey_from_initiator(self)
        self.verify_ipsec_sas(is_rekey=True)


class TestInitiatorPsk(TemplateInitiator, Ikev2Params):
    """test ikev2 initiator - pre shared key auth"""

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "is_initiator": False,  # seen from test case perspective
                # thus vpp is initiator
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # "aes-gcm-16"
                    "crypto_key_size": 256,
                    "dh_group": 15,  # "modp-3072"
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # "aes-cbc"
                    "crypto_key_size": 256,
                    # "hmac-sha2-256-128"
                    "integ_alg": 12,
                },
                "responder_hostname": {
                    "hostname": "vpp.responder.org",
                    "sw_if_index": self.pg0.sw_if_index,
                },
            }
        )


class TestInitiatorInitResponseNatPort(TestInitiatorPsk):
    """VPP sends its IKE_SA_INIT to port 500, the response comes back to
    port 500, RFC 7296 section 2.23: one on port 4500 is dropped"""

    vpp_worker_count = 0

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_initiator(self):
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_sa_init(name=self.p.profile_name)
        self.verify_sa_init_request(self.pg0.get_capture(1)[0])
        resp = self.create_init_response()
        packet = self.create_packet(
            self.pg0, resp[ikev2.IKEv2], self.sa.sport, 4500, True, self.ip6
        )
        self.send_and_assert_no_replies(self.pg0, packet)
        self.assertEqual(
            1, self.statistics.get_err_counter("/err/ikev2-ip4-natt/ike_resp_ignore")
        )


class TestInitiatorEcp384(TemplateInitiator, Ikev2Params):
    """test ikev2 initiator - ecp384 key exchange (RFC 5903 shared secret)"""

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "is_initiator": False,  # seen from test case perspective
                # thus vpp is initiator
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "384randECPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # "aes-gcm-16"
                    "crypto_key_size": 256,
                    "dh_group": 20,  # "ecp-384"
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # "aes-cbc"
                    "crypto_key_size": 256,
                    # "hmac-sha2-256-128"
                    "integ_alg": 12,
                },
                "responder_hostname": {
                    "hostname": "vpp.responder.org",
                    "sw_if_index": self.pg0.sw_if_index,
                },
            }
        )


class TestInitiatorTunItfDeletedAuth(TestInitiatorPsk):
    """test ikev2 initiator - delete the tunnel interface before IKE_AUTH"""

    def config_tc(self):
        super(TestInitiatorTunItfDeletedAuth, self).config_tc()
        self.tun_itf = VppIpIpTunInterface(
            self, self.pg0, self.pg0.local_ip4, self.pg0.remote_ip4
        )
        self.tun_itf.add_vpp_config()
        self.tun_itf.admin_up()
        self.p.set_tunnel_interface(self.tun_itf.sw_if_index)

    def tearDown(self):
        # the IKE SA is deleted with the tunnel interface in test_initiator
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_initiator(self):
        # unrelated SAs with the IDs of a child SA that is not installed:
        # 0 and 0 with the alternate bit (ikev2_flip_alternate_sa_bit)
        sas = [
            VppIpsecSA(
                self,
                sa_id,
                1000 + sa_id,
                VppEnum.vl_api_ipsec_integ_alg_t.IPSEC_API_INTEG_ALG_SHA1_96,
                b"C91KUR9GYMm5GfkEvNjX",
                VppEnum.vl_api_ipsec_crypto_alg_t.IPSEC_API_CRYPTO_ALG_AES_CBC_128,
                b"JPjyOWBciTmuwbBr",
                VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_ESP,
            )
            for sa_id in (0, 0x800)
        ]
        for sa in sas:
            sa.add_vpp_config()
        # IKE_SA_INIT exchanged, IKE_AUTH sent by VPP and not answered
        self.initiate_sa_init()
        self.tun_itf.remove_vpp_config()
        for sa in sas:
            self.assertTrue(sa.query_vpp_config())
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        r = self.vapi.ikev2_profile_dump()
        self.assertEqual(r[0].profile.tun_itf, 0xFFFFFFFF)


class TestInitiatorRequestWindowSize(TestInitiatorPsk):
    """test initiator - request window size (1)"""

    vpp_worker_count = 2

    def rekey_respond(self, req, update_child_sa_data):
        ih = self.get_ike_header(req)
        plain = self.sa.hmac_and_decrypt(ih)
        sa = ikev2.IKEv2_payload_SA(plain)
        old_spi = self.sa.child_sas[0].ispi
        if update_child_sa_data:
            prop = sa[ikev2.IKEv2_payload_Proposal]
            self.sa.i_nonce = sa[ikev2.IKEv2_payload_Nonce].load
            self.sa.r_nonce = self.sa.i_nonce
            self.sa.child_sas[0].ispi = prop.SPI
            self.sa.child_sas[0].rspi = prop.SPI
            self.sa.calc_child_keys()

        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Response",
            exch_type=36,
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, sa, "SA")
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.send_expect_old_child_delete(packet, old_spi)

    def test_initiator(self):
        super(TestInitiatorRequestWindowSize, self).test_initiator()
        self.pg0.enable_capture()
        self.pg_start()
        ispi = int.from_bytes(self.sa.child_sas[0].ispi, "little")
        self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        # one request at a time: the second waits for the first response
        with self.vapi.assert_negative_api_retval():
            self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        capture = self.get_vpp_capture()

        self.rekey_respond(capture[0], True)

        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas(is_rekey=True)


class TestInitiatorRekey(TestInitiatorPsk):
    """test ikev2 initiator - rekey"""

    vpp_worker_count = 2

    def rekey_from_initiator(self):
        ispi = int.from_bytes(self.sa.child_sas[0].ispi, "little")
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        capture = self.get_vpp_capture()
        self.assertEqual(capture[0][UDP].sport, self.sa.dport)
        self.assertEqual(capture[0][UDP].dport, self.sa.sport)
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.exch_type, 36)  # CHILD_SA
        self.assertNotIn("Response", ih.flags)
        self.assertIn("Initiator", ih.flags)
        plain = self.sa.hmac_and_decrypt(ih)
        sa = ikev2.IKEv2_payload_SA(plain)
        self.assertEqual(
            self.has_notify(ih, plain, USE_TRANSPORT_MODE),
            self.transport_mode_on_wire(),
        )
        prop = sa[ikev2.IKEv2_payload_Proposal]
        self.sa.i_nonce = sa[ikev2.IKEv2_payload_Nonce].load
        self.sa.r_nonce = self.sa.i_nonce
        self.old_child = self.sa.child_sas[0].ispi, self.sa.child_sas[0].rspi
        # update new responder SPI
        self.sa.child_sas[0].ispi = prop.SPI
        self.sa.child_sas[0].rspi = prop.SPI
        self.sa.calc_child_keys()
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Response",
            exch_type=36,
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, sa, "SA")
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.old_child_delete = self.send_expect_old_child_delete(
            packet, self.old_child[0]
        )

    def test_initiator(self):
        super(TestInitiatorRekey, self).test_initiator()
        self.rekey_from_initiator()
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas(is_rekey=True)


class TestInitiatorRekeyDuringGrace(TestInitiatorRekey):
    """A second local rekey waits for the previous rekey's grace period."""

    def test_initiator(self):
        super().test_initiator()
        ispi = int.from_bytes(self.sa.child_sas[0].ispi, "little")
        self.pg0.enable_capture()
        self.pg_start()
        with self.vapi.assert_negative_api_retval():
            self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        self.pg0.assert_nothing_captured()
        self.verify_ipsec_sas(is_rekey=True)


class TestInitiatorPeerDeleteReinit(TestInitiatorPsk):
    """An IKE SA of a profile, deleted by the peer, is initiated again; only
    a local delete takes it down."""

    def test_initiator(self):
        super().test_initiator()
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            exch_type="INFORMATIONAL",
            id=self.sa.new_msg_id(),
        )
        del_sa = ikev2.IKEv2_payload_Delete(proto="IKEv2")
        ike_msg = self.encrypt_ike_msg(header, del_sa, "Delete")
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(2)
        ihs = sorted(
            (self.get_ike_header(c) for c in capture), key=lambda ih: ih.exch_type
        )
        self.assertEqual(ihs[0].exch_type, 34)  # IKE_SA_INIT
        self.assertIn("Initiator", ihs[0].flags)
        self.assertNotIn("Response", ihs[0].flags)
        self.assertNotEqual(ihs[0].init_SPI, self.sa.ispi)
        self.verify_del_sa(ihs[1])
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)

    def delete_sas(self):
        # the IKE SA is gone, removing the profile ends its new IKE_SA_INIT
        self.p.remove_vpp_config()
        self.assertIsNone(self.p.query_vpp_config())


class TestInitiatorSmallBuffers(TestInitiatorPsk):
    """Messages larger than a buffer are sent and received in chains of
    buffers; a retransmitted IKE_SA_INIT request is sent again in full."""

    extra_vpp_config = ["buffers", "{", "default data-size 512", "}"]

    def test_initiator(self):
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_sa_init(name=self.p.profile_name)
        first = self.pg0.get_capture(1)[0]
        self.pg0.enable_capture()
        self.pg_start()
        again = self.pg0.get_capture(1, timeout=10)[0]
        self.assertGreater(len(first[ikev2.IKEv2]), 512)
        self.assertEqual(bytes(again[ikev2.IKEv2]), bytes(first[ikev2.IKEv2]))
        self.verify_sa_init_request(first)
        self.send_init_response()
        self.sa.auth_init()
        self.sa.calc_child_keys()
        self.send_auth_response()
        self.verify_ike_sas()
        self.verify_ipsec_sas()


class TestInitiatorRekeyDeleteOld(TestInitiatorRekey):
    """The old inbound SA of a local rekey goes once the peer answers the
    Delete of the old Child SA (RFC 7296 section 2.8)."""

    def test_initiator(self):
        super().test_initiator()
        ih = self.old_child_delete
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Response",
            exch_type="INFORMATIONAL",
            id=ih.id,
            next_payload="Encrypted",
        )
        delete = ikev2.IKEv2_payload_Delete(
            proto="ESP", SPIsize=4, SPInum=1, SPIs=self.old_child[1]
        )
        resp = self.encrypt_ike_msg(header, delete, "Delete")
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.send_and_assert_no_replies(self.pg0, packet)
        # removed by the next run of the IKEv2 manager process
        for _ in range(50):
            if len(self.vapi.ipsec_sa_dump()) == 2:
                break
            self.sleep(0.1)
        self.verify_ipsec_sas()


class TestInitiatorNATPortRekey(TestInitiatorRekey):
    """Local Child rekey uses the authenticated peer's NAT mapping."""

    def config_tc(self):
        TestInitiatorNATT.config_tc(self)

    def send_auth_response(self):
        self.sa.sport = 62000
        super().send_auth_response()


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestInitiatorGreTransportMode(TestInitiatorRekey):
    """test ikev2 initiator - USE_TRANSPORT_MODE on GRE, IKE_AUTH and rekey"""

    use_transport_mode = True
    gre_tunnel = True


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestInitiatorGreTunnelMode(TestInitiatorPsk):
    """test ikev2 initiator - USE_TRANSPORT_MODE declined on GRE"""

    gre_tunnel = True


class TestInitiatorPeerRekey(TestInitiatorPsk):
    """An original IKE responder can initiate a Child SA rekey."""

    pfs_group = 0
    additional_child = False
    delete_new_child = False

    def after_handshake(self):
        pass

    def test_initiator(self):
        super().test_initiator()
        self.after_handshake()
        old_spi = self.sa.child_sas[0].rspi
        old_local_spi = self.sa.child_sas[0].ispi
        old_child = copy(self.sa.child_sas[0])
        original_nonces = self.sa.i_nonce, self.sa.r_nonce
        new_spi = os.urandom(4)
        self.sa.r_nonce = os.urandom(32)
        if self.pfs_group:
            self.sa.ike_dh = DH_GROUP_IDS[self.pfs_group]
            self.sa.ike_dh_id = DH_TRANSFORM_IDS.get(self.sa.ike_dh, self.sa.ike_dh)
            self.sa.generate_dh_data()
        payload, _ = TemplateResponder.generate_auth_payload(
            self, kex=bool(self.pfs_group)
        )
        proposal = payload[ikev2.IKEv2_payload_Proposal].copy()
        proposal.SPI = new_spi
        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        plain = ikev2.IKEv2_payload_Nonce(
            load=self.sa.r_nonce, next_payload="KE" if self.pfs_group else "SA"
        )
        if self.pfs_group:
            plain /= ikev2.IKEv2_payload_KE(
                group=self.pfs_group, load=self.sa.my_dh_pub_key, next_payload="SA"
            )
        notification = ikev2.IKEv2_payload_Notify(
            type="REKEY_SA", proto="ESP", SPI=old_spi
        )
        if self.additional_child:
            notification = ikev2.IKEv2_payload_Notify(
                type=USE_TRANSPORT_MODE, next_payload="Notify"
            ) / ikev2.IKEv2_payload_Notify(type=16394)
        plain /= (
            ikev2.IKEv2_payload_SA(prop=proposal, next_payload="TSi")
            / ikev2.IKEv2_payload_TSi(
                number_of_TSs=len(tsr), traffic_selector=tsr, next_payload="TSr"
            )
            / ikev2.IKEv2_payload_TSr(
                number_of_TSs=len(tsi), traffic_selector=tsi, next_payload="Notify"
            )
            / notification
        )
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags=0,
            exch_type="CREATE_CHILD_SA",
        )
        bad_ts = plain.copy()
        bad_ts[ikev2.IKEv2_payload_TSi].traffic_selector = [
            ts.copy() for ts in bad_ts[ikev2.IKEv2_payload_TSi].traffic_selector
        ]
        bad_ts[ikev2.IKEv2_payload_TSi].traffic_selector[
            0
        ].starting_address_v4 = "10.1.0.0"
        rejected = [(bad_ts, 38)]  # TS_UNACCEPTABLE
        unknown_spi = os.urandom(4)
        if not self.additional_child:
            unknown_child = plain.copy()
            unknown_child[ikev2.IKEv2_payload_Notify].SPI = unknown_spi
            rejected.append((unknown_child, 44))  # CHILD_SA_NOT_FOUND
        if self.pfs_group:
            bad_ke = plain.copy()
            bad_ke[ikev2.IKEv2_payload_KE].load = self.sa.my_dh_pub_key[:-1]
            invalid_point = plain.copy()
            invalid_point[ikev2.IKEv2_payload_KE].load = bytes(
                len(self.sa.my_dh_pub_key)
            )
            missing_ke = plain.copy()
            missing_ke[ikev2.IKEv2_payload_Nonce].payload = missing_ke[
                ikev2.IKEv2_payload_KE
            ].payload
            missing_ke[ikev2.IKEv2_payload_Nonce].next_payload = "SA"
            rejected.extend(
                [(bad_ke, 17), (missing_ke, 17), (invalid_point, 17)]
            )  # INVALID_KE_PAYLOAD
        for invalid, expected in rejected:
            packet = self.create_packet(
                self.pg0, self.encrypt_ike_msg(header, invalid, "Nonce")
            )
            reply = self.get_ike_header(
                self.send_and_expect(self.pg0, packet, self.pg0)[0]
            )
            notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
            self.assertEqual(notify.type, expected)
            if expected == 17:
                self.assertEqual(int.from_bytes(notify.load, "big"), self.pfs_group)
            if expected == 44:
                self.assertEqual(notify.proto, 3)  # ESP
                self.assertEqual(notify.SPI, unknown_spi)
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
            header.id = self.sa.new_msg_id()
        unsupported = proposal.copy()
        unsupported.SPI = os.urandom(4)
        unsupported.trans_nb = 1
        unsupported.trans = ikev2.IKEv2_payload_Transform(
            transform_type="Encryption", transform_id=65535
        )
        unsupported.next_payload = 2
        proposal.proposal = 2
        proposal.trans = (
            ikev2.IKEv2_payload_Transform(
                transform_type="Encryption", transform_id=65535, next_payload=3
            )
            / proposal.trans
        )
        proposal.trans_nb += 1
        plain[ikev2.IKEv2_payload_SA].prop = unsupported / proposal
        request = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, plain, "Nonce")
        )
        self.pg0.add_stream(request)
        self.pg0.enable_capture()
        self.pg_start()
        response = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(response.id, header.id)
        self.assertEqual(response.exch_type, 36)
        self.assertIn("Initiator", response.flags)
        self.assertIn("Response", response.flags)
        replay = self.get_ike_header(
            self.send_and_expect(self.pg0, request, self.pg0)[0]
        )
        self.assertEqual(bytes(replay), bytes(response))
        payload = ikev2.IKEv2_payload_SA(self.sa.hmac_and_decrypt(response))
        self.assertEqual(payload[ikev2.IKEv2_payload_Proposal].proposal, 2)
        child = self.sa.child_sas[0]
        child.ispi = payload[ikev2.IKEv2_payload_Proposal].SPI
        child.rspi = new_spi
        self.assertNotEqual(child.rspi, old_spi)
        self.sa.i_nonce, self.sa.r_nonce = (
            self.sa.r_nonce,
            payload[ikev2.IKEv2_payload_Nonce].load,
        )
        if self.pfs_group:
            ke = payload[ikev2.IKEv2_payload_KE]
            self.assertEqual(ke.group, self.pfs_group)
            self.sa.i_dh_data = ke.load
            self.sa.complete_dh_data()
        self.sa.calc_child_keys(kex=bool(self.pfs_group))
        child.sk_ei, child.sk_er = child.sk_er, child.sk_ei
        child.sk_ai, child.sk_ar = child.sk_ar, child.sk_ai
        self.sa.i_nonce, self.sa.r_nonce = original_nonces
        if self.additional_child:
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 4)
            protection = self.vapi.ipsec_tunnel_protect_dump(sw_if_index=0xFFFFFFFF)[
                0
            ].tun
            self.assertEqual(protection.n_sa_in, 2)
            header.id = self.sa.new_msg_id()
            header.exch_type = 37
            delete = ikev2.IKEv2_payload_Delete(
                proto="ESP",
                SPIsize=4,
                SPInum=1,
                SPIs=child.rspi if self.delete_new_child else old_spi,
            )
            packet = self.create_packet(
                self.pg0, self.encrypt_ike_msg(header, delete, "Delete")
            )
            reply = self.get_ike_header(
                self.send_and_expect(self.pg0, packet, self.pg0)[0]
            )
            deleted = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(reply))
            self.assertEqual(
                deleted.SPIs, child.ispi if self.delete_new_child else old_local_spi
            )
            current = self.vapi.ipsec_tunnel_protect_dump(sw_if_index=0xFFFFFFFF)[0].tun
            if self.delete_new_child:
                self.assertNotEqual(current.sa_out, protection.sa_out)
                child = self.sa.child_sas[0] = old_child
            else:
                self.assertEqual(current.sa_out, protection.sa_out)
            self.assertEqual(current.n_sa_in, 1)
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        self.verify_ike_sas()
        self.verify_ipsec_sas(is_rekey=not self.additional_child)
        self.check_esp(child)
        self.vapi.ikev2_plugin_set_sleep_interval(timeout=0.1)
        for _ in range(50):
            if len(self.vapi.ipsec_sa_dump()) == 2:
                break
            time.sleep(0.1)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)

    def check_esp(self, child):
        protection = self.vapi.ipsec_tunnel_protect_dump(sw_if_index=0xFFFFFFFF)[0].tun
        self.vapi.sw_interface_set_flags(sw_if_index=protection.sw_if_index, flags=1)
        self.vapi.sw_interface_set_unnumbered(
            self.pg0.sw_if_index, protection.sw_if_index
        )
        VppIpRoute(
            self,
            "10.0.0.0",
            24,
            [VppRoutePath("0.0.0.0", protection.sw_if_index)],
        ).add_vpp_config()
        inbound = SecurityAssociation(
            ESP,
            spi=int.from_bytes(child.ispi, "big"),
            crypt_algo="AES-CBC",
            crypt_key=child.sk_er,
            auth_algo="SHA2-256-128",
            auth_key=child.sk_ar,
        )
        inner = (
            IP(src="10.0.0.1", dst=self.pg1.remote_ip4)
            / UDP(sport=44444, dport=44445)
            / Raw(b"peer-rekey")
        )
        outer = IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
        encrypted = inbound.encrypt(
            outer / GRE() / inner if self.gre_tunnel else outer / inner
        )
        result = self.send_and_expect(
            self.pg0,
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac) / encrypted,
            self.pg1,
        )[0]
        self.assertEqual(result[IP].src, inner.src)
        self.assertEqual(result[Raw].load, b"peer-rekey")
        outbound = SecurityAssociation(
            ESP,
            spi=int.from_bytes(child.rspi, "big"),
            crypt_algo="AES-CBC",
            crypt_key=child.sk_ei,
            auth_algo="SHA2-256-128",
            auth_key=child.sk_ai,
        )
        result = self.send_and_expect(
            self.pg1,
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IP(src=self.pg1.remote_ip4, dst="10.0.0.1")
            / UDP(sport=44444, dport=44445)
            / Raw(b"peer-rekey"),
            self.pg0,
        )[0]
        self.assertEqual(outbound.decrypt(result[IP])[Raw].load, b"peer-rekey")


class TestInitiatorPeerRekeyAfterRefusal(TestInitiatorPeerRekey):
    """A refused local rekey does not block a later peer-initiated rekey."""

    def before_refusal(self, request):
        pass

    def after_handshake(self):
        ispi = int.from_bytes(self.sa.child_sas[0].ispi, "little")
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        request = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(request.exch_type, 36)  # CREATE_CHILD_SA
        self.assertNotIn("Response", request.flags)
        # every exchange has a fresh nonce, VPP keeps the one it sent
        plain = self.sa.hmac_and_decrypt(request)
        self.sa.i_nonce = ikev2.IKEv2_payload_SA(plain)[ikev2.IKEv2_payload_Nonce].load
        self.before_refusal(request)
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Response",
            exch_type=36,
            id=request.id,
            next_payload="Encrypted",
        )
        refusal = ikev2.IKEv2_payload_Notify(type=43)  # TEMPORARY_FAILURE
        packet = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, refusal, "Notify")
        )
        self.send_and_assert_no_replies(self.pg0, packet)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        # a valid authenticated refusal is not a malformed packet
        self.assert_counter(0, "malformed_packet")


class TestInitiatorPeerRekeyRefusalAfterProbe(TestInitiatorPeerRekeyAfterRefusal):
    """An unanswered rekey request is retransmitted unchanged, and no
    liveness probe is sent while it waits for its response (RFC 7296
    section 2.1)."""

    def config_params(self, params={}):
        super().config_params({**params, "dpd_disabled": False})

    def test_initiator(self):
        self.vapi.ikev2_profile_set_liveness(period=2, max_retries=10)
        super().test_initiator()

    def before_refusal(self, request):
        self.pg0.enable_capture()
        self.pg_start()
        again = self.get_ike_header(self.pg0.get_capture(1, timeout=10)[0])
        self.assertEqual(again.exch_type, 36)  # CREATE_CHILD_SA
        self.assertEqual(again.id, request.id)
        self.assertEqual(bytes(again), bytes(request))


class TestInitiatorPeerPfsRekey(TestInitiatorPeerRekey):
    """Peer-initiated Child SA rekey with ECP-384 PFS."""

    pfs_group = 20


class TestInitiatorPeerRekeySA(TestInitiatorPsk):
    """The original IKE responder rekeys the IKE SA and becomes the
    initiator of the new one (RFC 7296 section 2.18)"""

    vpp_worker_count = 2

    def new_ike_sa(self):
        """the new IKE SA of the peer, which is its initiator"""
        old = self.sa
        newsa = copy(old)
        newsa.is_initiator = True
        newsa.ispi = os.urandom(8)
        newsa.rspi = 8 * b"\x00"
        newsa.i_nonce = os.urandom(32)
        newsa.msg_id = 0
        newsa.i_id, newsa.r_id = old.r_id, old.i_id
        c = copy(old.child_sas[0])
        c.ispi, c.rspi = c.rspi, c.ispi
        for i, r in (("sk_ei", "sk_er"), ("sk_ai", "sk_ar"), ("salt_ei", "salt_er")):
            if hasattr(c, i):
                vi, vr = getattr(c, i), getattr(c, r)
                setattr(c, i, vr)
                setattr(c, r, vi)
        newsa.child_sas = [c]
        newsa.generate_dh_data()
        return newsa

    def verify_del_sa(self, packet):
        if self.sa.is_initiator:
            TemplateResponder.verify_del_sa(self, packet)
        else:
            super().verify_del_sa(packet)

    def initiate_del_sa_from_initiator(self):
        """VPP deletes the IKE SA, also as the responder of it"""
        if not self.sa.is_initiator:
            return super().initiate_del_sa_from_initiator()
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_del_ike_sa(ispi=int.from_bytes(self.sa.ispi, "little"))
        ih = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertNotIn("Response", ih.flags)
        self.assertNotIn("Initiator", ih.flags)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        d = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(d.proto, 1)  # IKEv2
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator+Response",
            exch_type="INFORMATIONAL",
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, b"", None)
        self.send_and_assert_no_replies(self.pg0, resp)

    def rekey_ike_sa_from_responder(self, newsa):
        sa = TemplateResponder.generate_sa_init_payload(
            self, spi=newsa.ispi, dh_pub_key=newsa.i_dh_data, nonce=newsa.i_nonce
        )
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags=0,
            exch_type="CREATE_CHILD_SA",
        )
        packet = self.create_packet(
            self.pg0,
            self.encrypt_ike_msg(header, sa, "SA"),
            self.sa.sport,
            self.sa.dport,
            self.sa.natt,
            self.ip6,
        )
        ih = self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])
        self.assertIn("Response", ih.flags)
        self.assertIn("Initiator", ih.flags)
        plain = self.sa.hmac_and_decrypt(ih)
        resp = ikev2.IKEv2_payload_SA(plain)
        newsa.rspi = resp[ikev2.IKEv2_payload_Proposal].SPI
        newsa.r_nonce = resp[ikev2.IKEv2_payload_Nonce].load
        newsa.r_dh_data = resp[ikev2.IKEv2_payload_KE].load
        newsa.complete_dh_data()
        newsa.calc_keys(sk_d=self.sa.sk_d)

    def rekey_child_from_vpp(self):
        """VPP, the responder of the IKE SA, rekeys the Child SA"""
        c = self.sa.child_sas[0]
        old_vpp_spi = c.rspi
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_rekey_child_sa(ispi=int.from_bytes(c.ispi, "little"))
        ih = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(ih.exch_type, 36)  # CREATE_CHILD_SA
        self.assertNotIn("Response", ih.flags)
        self.assertNotIn("Initiator", ih.flags)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        plain = self.sa.hmac_and_decrypt(ih)
        sa = ikev2.IKEv2_payload_SA(plain)
        notify = sa[ikev2.IKEv2_payload_Notify]
        self.assertEqual(notify.type, 16393)  # REKEY_SA
        self.assertEqual(notify.SPI, old_vpp_spi)
        vpp_nonce = sa[ikev2.IKEv2_payload_Nonce].load
        my_nonce = os.urandom(32)
        my_spi = os.urandom(4)
        c.rspi = sa[ikev2.IKEv2_payload_Proposal].SPI
        c.ispi = my_spi
        sa[ikev2.IKEv2_payload_Proposal].SPI = my_spi
        sa[ikev2.IKEv2_payload_Nonce].load = my_nonce

        # the KEYMAT of the exchange VPP initiated, its keys come first; VPP
        # keeps its own nonce as the one of the responder of the IKE SA
        i_nonce = self.sa.i_nonce
        self.sa.i_nonce, self.sa.r_nonce = vpp_nonce, my_nonce
        self.sa.calc_child_keys()
        self.sa.i_nonce, self.sa.r_nonce = i_nonce, vpp_nonce
        c.sk_ei, c.sk_er = c.sk_er, c.sk_ei
        c.sk_ai, c.sk_ar = c.sk_ar, c.sk_ai
        if hasattr(c, "salt_ei"):
            c.salt_ei, c.salt_er = c.salt_er, c.salt_ei

        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator+Response",
            exch_type=36,
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, sa, "SA")
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.send_expect_old_child_delete(packet, old_vpp_spi)

    def test_initiator(self):
        super().test_initiator()
        newsa = self.new_ike_sa()
        self.rekey_ike_sa_from_responder(newsa)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 2)

        # the old IKE SA goes, the Child SA stays with the new one
        self.initiate_del_sa_from_responder()
        self.sa = newsa
        self.idi, self.idr = self.idr, self.idi
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas()

        # VPP sends as the responder of the new IKE SA
        self.rekey_child_from_vpp()
        self.verify_ike_sas()
        self.verify_ipsec_sas(is_rekey=True)


class TestInitiatorRekeyIkeSA(TestInitiatorRekey):
    """VPP rekeys the IKE SA, deletes the old one and rekeys the Child SA
    on the new one (RFC 7296 section 2.18)"""

    rekey_timeout = None

    def request_ike_sa_rekey(self):
        self.vapi.ikev2_initiate_rekey_ike_sa(
            ispi=int.from_bytes(self.sa.ispi, "little")
        )

    def rekey_requested(self):
        pass

    def rekey_ike_sa_from_vpp(self, refuse=False):
        """the test is the responder of the new IKE SA"""
        self.pg0.enable_capture()
        self.pg_start()
        self.request_ike_sa_rekey()
        capture = self.get_vpp_capture(timeout=self.rekey_timeout)
        self.rekey_requested()
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.exch_type, 36)  # CREATE_CHILD_SA
        self.assertNotIn("Response", ih.flags)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertEqual(ih.resp_SPI, self.sa.rspi)
        req = ikev2.IKEv2_payload_SA(self.sa.hmac_and_decrypt(ih))
        prop = req[ikev2.IKEv2_payload_Proposal]
        self.assertEqual(prop.proto, 1)  # IKE
        self.assertEqual(len(prop.SPI), 8)
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator+Response" if self.sa.is_initiator else "Response",
            exch_type=36,
            id=ih.id,
            next_payload="Encrypted",
        )
        if refuse:
            refusal = ikev2.IKEv2_payload_Notify(type=43)  # TEMPORARY_FAILURE
            packet = self.create_packet(
                self.pg0,
                self.encrypt_ike_msg(header, refusal, "Notify"),
                self.sa.sport,
                self.sa.dport,
                self.sa.natt,
                self.ip6,
            )
            self.send_and_assert_no_replies(self.pg0, packet)
            return

        old = self.sa
        newsa = copy(old)
        newsa.is_initiator = False
        newsa.ispi = prop.SPI
        newsa.rspi = os.urandom(8)
        newsa.i_nonce = req[ikev2.IKEv2_payload_Nonce].load
        newsa.r_nonce = os.urandom(len(newsa.i_nonce))
        newsa.i_dh_data = req[ikev2.IKEv2_payload_KE].load
        newsa.msg_id = 0
        newsa.generate_dh_data()
        newsa.complete_dh_data()
        newsa.calc_keys(sk_d=old.sk_d)
        if old.is_initiator:
            # VPP, the responder of the old IKE SA, initiates the new one
            newsa.i_id, newsa.r_id = old.r_id, old.i_id
            c = copy(old.child_sas[0])
            c.ispi, c.rspi = c.rspi, c.ispi
            for i, r in (
                ("sk_ei", "sk_er"),
                ("sk_ai", "sk_ar"),
                ("salt_ei", "salt_er"),
            ):
                if hasattr(c, i):
                    vi, vr = getattr(c, i), getattr(c, r)
                    setattr(c, i, vr)
                    setattr(c, r, vi)
            newsa.child_sas = [c]
            self.idi, self.idr = self.idr, self.idi

        prop.SPI = newsa.rspi
        req[ikev2.IKEv2_payload_Nonce].load = newsa.r_nonce
        req[ikev2.IKEv2_payload_KE].load = newsa.r_dh_data
        packet = self.create_packet(
            self.pg0,
            self.encrypt_ike_msg(header, req, "SA"),
            self.sa.sport,
            self.sa.dport,
            self.sa.natt,
            self.ip6,
        )
        ih = self.get_ike_header(self.send_and_expect_vpp(packet)[0])

        # VPP deletes the old IKE SA
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        self.assertNotIn("Response", ih.flags)
        self.assertEqual(ih.init_SPI, old.ispi)
        self.assertEqual(ih.resp_SPI, old.rspi)
        d = ikev2.IKEv2_payload_Delete(old.hmac_and_decrypt(ih))
        self.assertEqual(d.proto, 1)  # IKEv2
        self.sa = newsa

    def test_initiator(self):
        super(TestInitiatorRekey, self).test_initiator()
        self.rekey_ike_sa_from_vpp()
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas()

        # the Child SA is rekeyed under the keys of the new IKE SA
        self.rekey_from_initiator()
        self.verify_ike_sas()
        self.verify_ipsec_sas(is_rekey=True)


class TestInitiatorIkeLifetime(TestInitiatorRekeyIkeSA):
    """VPP rekeys the IKE SA when the IKE lifetime of the profile ends"""

    rekey_timeout = 10

    def request_ike_sa_rekey(self):
        self.vapi.ikev2_set_ike_sa_lifetime(name=self.p.profile_name, lifetime=1)

    def rekey_requested(self):
        # the new IKE SA is not rekeyed again during the test
        self.vapi.ikev2_set_ike_sa_lifetime(name=self.p.profile_name, lifetime=0)


class TestInitiatorRekeyIkeSARefused(TestInitiatorRekeyIkeSA):
    """A refused IKE SA rekey keeps the old IKE SA, a later one succeeds"""

    def test_initiator(self):
        super(TestInitiatorRekey, self).test_initiator()
        self.rekey_ike_sa_from_vpp(refuse=True)
        self.verify_ike_sas()
        self.verify_ipsec_sas()
        self.assert_counter(0, "malformed_packet")

        self.rekey_ike_sa_from_vpp()
        self.verify_ike_sas()
        self.verify_ipsec_sas()


class TestInitiatorPeerChildDelete(TestInitiatorPsk):
    """A Child SA Delete request from the original responder is answered
    with the SPI of the paired SA, RFC 7296 section 1.4.1."""

    def test_initiator(self):
        super().test_initiator()
        child = self.sa.child_sas[0]
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags=0,
            exch_type="INFORMATIONAL",
        )
        # the peer names its inbound SA, the response names the inbound SA of VPP
        delete = ikev2.IKEv2_payload_Delete(
            proto="ESP", SPIsize=4, SPInum=1, SPIs=child.rspi
        )
        packet = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, delete, "Delete")
        )
        reply = self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])
        self.assertIn("Response", reply.flags)
        self.assertEqual(reply[ikev2.IKEv2_payload_Encrypted].next_payload, 42)
        paired = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(paired.proto, 3)  # ESP
        self.assertEqual(raw(paired)[-4:], child.ispi)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestInitiatorPeerAdditionalChild(TestInitiatorPeerPfsRekey):
    """An original responder can add a Child SA, then delete the old one."""

    additional_child = True
    use_transport_mode = True
    gre_tunnel = True


class TestInitiatorPeerAdditionalChildRejected(TestInitiatorPeerAdditionalChild):
    """Deleting a new Child restores the still-live old protection."""

    delete_new_child = True


class TestInitiatorEarlyCreateChild(TestInitiatorPsk):
    """RFC 7296 1.3: a CREATE_CHILD_SA before IKE_AUTH must not be processed.

    VPP is the original initiator. After IKE_SA_INIT the peer that answered it
    holds SK_* but, with PSK, cannot complete IKE_AUTH. An injected
    CREATE_CHILD_SA at this point must install no Child SA and draw no reply,
    and the legitimate IKE_AUTH must still complete afterwards.
    """

    def test_initiator(self):
        self.initiate_sa_init()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 1)
        # The initiator holds one proposed (not installed) Child before auth.
        children = len(self.vapi.ikev2_child_sa_dump(sa_index=0))

        tr_attr = self.sa.esp_crypto_attr()
        trans = self.sa.encr_transform(self.sa.esp_crypto, tr_attr)
        trans_nb = 3
        integ = self.sa.integ_transform(self.sa.esp_integ)
        if integ is not None:
            trans /= integ
            trans_nb += 1
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="No ESN"
        )
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="ESN"
        )
        proposal = ikev2.IKEv2_payload_Proposal(
            proposal=1,
            proto="ESP",
            SPIsize=4,
            SPI=os.urandom(4),
            trans_nb=trans_nb,
            trans=trans,
        )
        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        plain = (
            ikev2.IKEv2_payload_Nonce(load=os.urandom(32), next_payload="SA")
            / ikev2.IKEv2_payload_SA(prop=proposal, next_payload="TSi")
            / ikev2.IKEv2_payload_TSi(
                number_of_TSs=len(tsr), traffic_selector=tsr, next_payload="TSr"
            )
            / ikev2.IKEv2_payload_TSr(number_of_TSs=len(tsi), traffic_selector=tsi)
        )
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags=0,
            exch_type="CREATE_CHILD_SA",
        )
        packet = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, plain, "Nonce")
        )
        self.send_and_assert_no_replies(self.pg0, packet)
        self.assert_counter(1, "ike_req_ignore", "ip4")
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ikev2_child_sa_dump(sa_index=0)), children)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 1)

        # The real IKE_AUTH exchange still completes.
        self.sa.msg_id -= 1
        self.sa.auth_init()
        self.sa.calc_child_keys()
        self.send_auth_response()
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)


class TestInitiatorChildAfterRejectedTs(TestInitiatorPsk):
    """CREATE_CHILD_SA must not match an uninstalled Child SA after TS_UNACCEPTABLE."""

    def tearDown(self):
        self.del_sa_from_responder = True
        super().tearDown()

    def _send_create_child(self, rekey_spi=None):
        tr_attr = self.sa.esp_crypto_attr()
        trans = self.sa.encr_transform(self.sa.esp_crypto, tr_attr)
        trans_nb = 3
        integ = self.sa.integ_transform(self.sa.esp_integ)
        if integ is not None:
            trans /= integ
            trans_nb += 1
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="No ESN"
        )
        trans /= ikev2.IKEv2_payload_Transform(
            transform_type="Extended Sequence Number", transform_id="ESN"
        )
        proposal = ikev2.IKEv2_payload_Proposal(
            proposal=1,
            proto="ESP",
            SPIsize=4,
            SPI=os.urandom(4),
            trans_nb=trans_nb,
            trans=trans,
        )
        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        plain = (
            ikev2.IKEv2_payload_Nonce(load=os.urandom(32), next_payload="SA")
            / ikev2.IKEv2_payload_SA(prop=proposal, next_payload="TSi")
            / ikev2.IKEv2_payload_TSi(
                number_of_TSs=len(tsr), traffic_selector=tsr, next_payload="TSr"
            )
            / ikev2.IKEv2_payload_TSr(number_of_TSs=len(tsi), traffic_selector=tsi)
        )
        first_payload = "Nonce"
        if rekey_spi is not None:
            plain = (
                ikev2.IKEv2_payload_Notify(
                    next_payload="Nonce",
                    proto="ESP",
                    SPIsize=4,
                    type="REKEY_SA",
                    SPI=rekey_spi,
                    length=8 + len(rekey_spi),
                )
                / plain
            )
            first_payload = "Notify"
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags=0,
            exch_type="CREATE_CHILD_SA",
        )
        packet = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, plain, first_payload)
        )
        return self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])

    def test_initiator(self):
        self.initiate_sa_init()
        self.sa.auth_init()
        self.sa.calc_child_keys()
        child = self.sa.child_sas[0]
        child.remote_ts = {
            "start_addr": "198.51.100.1",
            "end_addr": "198.51.100.1",
        }
        self.send_auth_response()
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 1)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)

        # 1. Additional Child SA (no REKEY_SA) carrying the rejected selectors.
        reply = self._send_create_child()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.assertEqual(reply.exch_type, 36)  # CREATE_CHILD_SA
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(notify.type, 38)  # TS_UNACCEPTABLE

        # 2. Rekey (with REKEY_SA) naming the rejected Child SA's SPI.
        reply = self._send_create_child(rekey_spi=child.rspi)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.assertEqual(reply.exch_type, 36)  # CREATE_CHILD_SA
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(notify.type, 44)  # CHILD_SA_NOT_FOUND


class TestInitiatorDelSAFromResponder(TemplateInitiator, Ikev2Params):
    """test ikev2 initiator - delete IKE SA from responder"""

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "del_sa_from_responder": True,
                "is_initiator": False,  # seen from test case perspective
                # thus vpp is initiator
                "responder": {
                    "sw_if_index": self.pg0.sw_if_index,
                    "addr": self.pg0.remote_ip4,
                },
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # "aes-gcm-16"
                    "crypto_key_size": 256,
                    "dh_group": 15,  # "modp-3072"
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # "aes-cbc"
                    "crypto_key_size": 256,
                    # "hmac-sha2-256-128"
                    "integ_alg": 12,
                },
                "no_idr_in_auth": True,
            }
        )


class TestResponderInitBehindNATT(TemplateResponder, Ikev2Params):
    """test ikev2 responder - initiator behind NAT"""

    IKE_NODE_SUFFIX = "ip4-natt"
    vpp_worker_count = 2

    def config_tc(self):
        self.config_params({"i_natt": True})


class TestResponderPsk(TemplateResponder, Ikev2Params):
    """test ikev2 responder - pre shared key auth"""

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params()


class TestResponderDelChild(TestResponderPsk):
    """VPP, the responder of the IKE SA, deletes the Child SA with the SPI
    it expects on its inbound SA, RFC 7296 section 3.11"""

    vpp_worker_count = 0

    def test_responder(self):
        super().test_responder()
        c = self.sa.child_sas[0]
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_del_child_sa(ispi=int.from_bytes(c.ispi, "little"))
        ih = self.get_ike_header(self.get_vpp_capture()[0])
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        self.assertNotIn("Response", ih.flags)
        delete = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(delete.proto, 3)  # ESP
        self.assertEqual(delete.SPIs, c.rspi)
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator+Response",
            exch_type="INFORMATIONAL",
            id=ih.id,
            next_payload="Encrypted",
        )
        delete = ikev2.IKEv2_payload_Delete(
            proto="ESP", SPIsize=4, SPInum=1, SPIs=c.ispi
        )
        resp = self.encrypt_ike_msg(header, delete, "Delete")
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.before_delete_response()
        self.send_and_assert_no_replies(self.pg0, packet)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.after_delete()

    def before_delete_response(self):
        pass

    def after_delete(self):
        pass


class TestResponderDelChildLiveness(TestResponderDelChild):
    """The Delete payload of the peer's response is not repeated in the
    next request of VPP, a liveness check"""

    def config_tc(self):
        self.config_params({"dpd_disabled": False})

    def before_delete_response(self):
        # the response sets the next liveness check a period later
        self.vapi.ikev2_profile_set_liveness(period=1, max_retries=3)

    def after_delete(self):
        self.pg0.enable_capture()
        self.pg_start()
        ih = self.get_ike_header(self.get_vpp_capture(timeout=10)[0])
        self.vapi.ikev2_profile_set_liveness(period=30, max_retries=3)
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        self.assertNotIn("Response", ih.flags)
        self.assertEqual(self.sa.hmac_and_decrypt(ih), b"")
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Initiator+Response",
            exch_type="INFORMATIONAL",
            id=ih.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, b"", None)
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.send_and_assert_no_replies(self.pg0, packet)


class TestResponderFragmentedAuth(TestResponderPsk):
    """An IKE_AUTH request that comes in IP fragments is reassembled into a
    chain of buffers, and answered."""

    def send_sa_auth(self):
        plain, first_payload = self.generate_auth_payload(last_payload="VendorID")
        plain = (
            plain
            / ikev2.IKEv2_payload_VendorID(next_payload="Notify", vendorID=3000 * b"v")
            / self.last_notify("INITIAL_CONTACT")
        )
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="IKE_AUTH",
        )
        ike_msg = self.encrypt_ike_msg(header, plain, first_payload)
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        eth = Ether(src=packet[Ether].src, dst=packet[Ether].dst)
        frags = [eth / f for f in fragment(packet[IP], fragsize=1200)]
        self.assertGreater(len(frags), 2)
        self.pg0.add_stream(frags)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        self.verify_sa_auth_resp(capture[0])


class TestResponderSmallBuffers(TestResponderPsk):
    """Messages larger than a buffer, as reassembled packets are, are
    received and answered in chains of buffers."""

    extra_vpp_config = ["buffers", "{", "default data-size 512", "}"]


class TestResponderRekeyInstallFailure(TestResponderPsk):
    """A rekey whose new Child SA cannot be installed is answered with
    TEMPORARY_FAILURE (RFC 7296 section 2.25) and keeps the old Child SA."""

    def test_responder(self):
        super().test_responder()
        # The outbound SA id (top bits 0x80000000) encodes the thread and the
        # SA index; the new Child of a rekey takes the next slot, id + 1.
        local_id = next(
            sa.entry.sad_id
            for sa in self.vapi.ipsec_sa_dump()
            if sa.entry.sad_id & 0xC0000000 == 0x80000000
        )
        VppIpsecSA(
            self,
            local_id + 1,
            0x5555,
            VppEnum.vl_api_ipsec_integ_alg_t.IPSEC_API_INTEG_ALG_SHA1_96,
            b"C91KUR9GYMm5GfkEvNjX",
            VppEnum.vl_api_ipsec_crypto_alg_t.IPSEC_API_CRYPTO_ALG_AES_CBC_128,
            b"JPjyOWBciTmuwbBr",
            VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_ESP,
        ).add_vpp_config()
        installed = sorted(sa.entry.sad_id for sa in self.vapi.ipsec_sa_dump())

        reply = self.get_ike_header(
            self.send_and_expect(self.pg0, [self.create_rekey_request()], self.pg0)[0]
        )
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(notify.type, 43)  # TEMPORARY_FAILURE
        self.assertEqual(
            sorted(sa.entry.sad_id for sa in self.vapi.ipsec_sa_dump()), installed
        )


class TestResponderTunItfDeleted(TestResponderPsk):
    """test ikev2 responder - delete the profile tunnel interface"""

    def config_tc(self):
        super(TestResponderTunItfDeleted, self).config_tc()
        self.tun_itf = VppIpIpTunInterface(
            self, self.pg0, self.pg0.local_ip4, self.pg0.remote_ip4
        )
        self.tun_itf.add_vpp_config()
        self.tun_itf.admin_up()
        self.p.set_tunnel_interface(self.tun_itf.sw_if_index)

    def tearDown(self):
        # the IKE SA is deleted with the tunnel interface in test_responder
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_responder(self):
        super(TestResponderTunItfDeleted, self).test_responder()
        self.pg0.enable_capture()
        self.pg_start()
        self.tun_itf.remove_vpp_config()
        capture = self.pg0.get_capture(1)
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        self.assertNotIn("Response", ih.flags)
        plain = self.sa.hmac_and_decrypt(ih)
        d = ikev2.IKEv2_payload_Delete(plain)
        self.assertEqual(d.proto, 1)  # proto=IKEv2
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        r = self.vapi.ikev2_profile_dump()
        self.assertEqual(r[0].profile.tun_itf, 0xFFFFFFFF)


class TestResponderPskNullEsp(TestResponderPsk):
    """test ikev2 responder - ESP null encryption"""

    def config_tc(self):
        self.config_params({"esp-crypto": ("NULL", 0), "esp-integ": "SHA2-256-128"})


class TestResponderPskAesCtrEsp(TestResponderPsk):
    """test ikev2 responder - ESP AES-CTR encryption"""

    def config_tc(self):
        self.config_params({"esp-crypto": ("AES-CTR", 32), "esp-integ": "SHA2-256-128"})


class TestResponderPskAesGmacEsp(TestResponderPsk):
    """test ikev2 responder - ESP AES-GMAC authentication"""

    def config_tc(self):
        self.config_params({"esp-crypto": ("NULL", 0), "esp-integ": "AES-256-GMAC"})


class TestResponderPskPrfAesCmac(TestResponderPsk):
    """test ikev2 responder - PRF AES-CMAC"""

    def config_tc(self):
        self.config_params({"ike-prf": "PRF_AES128_CMAC"})


class TestResponderPskIntegAesCmac(TestResponderPsk):
    """test ikev2 responder - integrity AES-CMAC"""

    def config_tc(self):
        self.config_params({"ike-integ": "AES-CMAC-96"})


class TestResponderEmptyNatDetection(TemplateResponder, Ikev2Params):
    """An IKE_SA_INIT request with a NAT detection notify without data is dropped."""

    def config_tc(self):
        self.config_params()

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_responder(self):
        for notify in ("NAT_DETECTION_SOURCE_IP", "NAT_DETECTION_DESTINATION_IP"):
            msg = (
                ikev2.IKEv2(
                    init_SPI=self.sa.ispi, flags="Initiator", exch_type="IKE_SA_INIT"
                )
                / self.generate_sa_init_payload(next_payload="Notify")
                / ikev2.IKEv2_payload_Notify(type=notify)
            )
            packet = self.create_packet(
                self.pg0, msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
            )
            self.send_and_assert_no_replies(self.pg0, packet)
            self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)


class TestResponderDpd(TestResponderPsk):
    """
    Dead peer detection test
    """

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params({"dpd_disabled": False})

    def tearDown(self):
        pass

    def test_responder(self):
        self.vapi.ikev2_profile_set_liveness(period=2, max_retries=1)
        super(TestResponderDpd, self).test_responder()
        self.pg0.enable_capture()
        self.pg_start()
        # capture empty request but don't reply
        capture = self.pg0.get_capture(expected_count=1, timeout=5)
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        plain = self.sa.hmac_and_decrypt(ih)
        self.assertEqual(plain, b"")
        deadline = time.monotonic() + 3
        while True:
            ike_sas = self.vapi.ikev2_sa_dump()
            ike_sas_v2 = self.vapi.ikev2_sa_v2_dump()
            ipsec_sas = self.vapi.ipsec_sa_dump()
            remaining = deadline - time.monotonic()
            if not (ike_sas or ike_sas_v2 or ipsec_sas) or remaining <= 0:
                break
            time.sleep(min(0.1, remaining))

        self.assertEqual(len(ike_sas), 0, "IKE SA remains after DPD")
        self.assertEqual(len(ike_sas_v2), 0, "IKE SA remains in the v2 dump after DPD")
        self.assertEqual(len(ipsec_sas), 0, "IPsec SA remains after DPD")


class TestResponderRekey(TestResponderPsk):
    """test ikev2 responder - rekey"""

    WITH_KEX = False
    vpp_worker_count = 2

    def send_rekey_from_initiator(self):
        if self.WITH_KEX:
            self.sa.generate_dh_data()
        packet = self.create_rekey_request(kex=self.WITH_KEX)
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        return capture

    def process_rekey_response(self, capture):
        ih = self.get_ike_header(capture[0])
        plain = self.sa.hmac_and_decrypt(ih)
        sa = ikev2.IKEv2_payload_SA(plain)
        self.assertEqual(
            self.has_notify(ih, plain, USE_TRANSPORT_MODE),
            self.expect_transport_mode_resp(),
        )
        prop = sa[ikev2.IKEv2_payload_Proposal]
        self.sa.r_nonce = sa[ikev2.IKEv2_payload_Nonce].load
        # update new responder SPI
        self.sa.child_sas[0].rspi = prop.SPI
        if self.WITH_KEX:
            self.sa.r_dh_data = sa[ikev2.IKEv2_payload_KE].load
            self.sa.complete_dh_data()
        self.sa.calc_child_keys(kex=self.WITH_KEX)

    def test_responder(self):
        super(TestResponderRekey, self).test_responder()
        self.process_rekey_response(self.send_rekey_from_initiator())
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas(is_rekey=True)
        self.assert_counter(1, "rekey_req", self.IKE_NODE_SUFFIX)
        r = self.vapi.ikev2_sa_dump()
        self.assertEqual(r[0].sa.stats.n_rekey_req, 1)
        r = self.vapi.ikev2_sa_v2_dump()
        self.assertEqual(r[0].sa.stats.n_rekey_req, 1)


class TestResponderReplayWindow(TestResponderRekey):
    """IKEv2 profile replay window applies to inbound SAs after rekey."""

    def setUp(self):
        super().setUp()
        self.vapi.cli("ikev2 profile set pr1 anti-replay-window 4096")
        with self.assertRaisesRegex(CliFailedCommandError, "64 to 4096"):
            self.vapi.cli("ikev2 profile set pr1 anti-replay-window 8192")
        self.vapi.cli("ikev2 profile set pr1 anti-replay-window 1024")

    def test_responder(self):
        super().test_responder()
        sizes = [
            sa.entry.anti_replay_window_size for sa in self.vapi.ipsec_sa_v5_dump()
        ]
        self.assertCountEqual(sizes, [64, 1024, 1024])


class TestResponderTransportMode(TestResponderRekey):
    """test ikev2 responder - USE_TRANSPORT_MODE declined on ipip"""

    use_transport_mode = True


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestResponderGreTransportMode(TestResponderRekey):
    """test ikev2 responder - USE_TRANSPORT_MODE on GRE, IKE_AUTH and rekey"""

    use_transport_mode = True
    gre_tunnel = True


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestResponderGreAutoNATT(TestResponderRekey):
    """Decline GRE transport mode when the initiator is behind NAT."""

    IKE_NODE_SUFFIX = "ip4-natt"
    gre_tunnel = True
    use_transport_mode = True

    def setUp(self):
        super().setUp()
        self.gre_if.config_ip4()

    def tearDown(self):
        self.gre_if.unconfig_ip4()
        super().tearDown()

    def config_tc(self):
        self.config_params({"i_natt": True})
        self.p.add_local_ts(self.pg0.local_ip4, self.pg0.local_ip4)
        self.p.add_remote_ts(self.pg0.remote_ip4, self.pg0.remote_ip4)
        child = self.sa.child_sas[0]
        child.local_ts = self.p.remote_ts
        child.remote_ts = self.p.local_ts

    def verify_esp(self):
        child = self.sa.child_sas[0]
        peer_to_vpp = SecurityAssociation(
            ESP,
            spi=int.from_bytes(child.rspi, "big"),
            crypt_algo=self.sa.esp_crypto,
            crypt_key=child.sk_ei,
            auth_algo=self.sa.esp_integ,
            auth_key=child.sk_ai,
            tunnel_header=IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4),
            nat_t_header=UDP(sport=4500, dport=4500),
        )
        vpp_to_peer = SecurityAssociation(
            ESP,
            spi=int.from_bytes(child.ispi, "big"),
            crypt_algo=self.sa.esp_crypto,
            crypt_key=child.sk_er,
            auth_algo=self.sa.esp_integ,
            auth_key=child.sk_ar,
            tunnel_header=IP(src=self.pg0.local_ip4, dst=self.pg0.remote_ip4),
            nat_t_header=UDP(sport=4500, dport=4500),
        )
        inbound = Ether(
            src=self.pg0.remote_mac, dst=self.pg0.local_mac
        ) / peer_to_vpp.encrypt(
            IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
            / GRE()
            / IP(src=self.pg1.local_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1144, dport=2233)
            / Raw(b"GRE NAT")
        )
        received = self.send_and_expect(self.pg0, [inbound], self.pg1)[0]
        self.assertEqual(received[IP].dst, self.pg1.remote_ip4)

        outbound = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / IP(src=self.pg1.remote_ip4, dst="1.1.1.2")
            / UDP(sport=2233, dport=1144)
            / Raw(b"GRE NAT")
        )
        received = self.send_and_expect(self.pg1, [outbound], self.pg0)[0]
        self.assertEqual(received[UDP].sport, 4500)
        self.assertEqual(received[UDP].dport, 4500)
        decrypted = vpp_to_peer.decrypt(received[IP])
        self.assertEqual(decrypted[GRE][IP].dst, "1.1.1.2")

    def test_responder(self):
        TestResponderPsk.test_responder(self)
        VppIpRoute(
            self,
            "1.1.1.2",
            32,
            [VppRoutePath(self.pg0.remote_ip4, self.gre_if.sw_if_index)],
        ).add_vpp_config()
        self.verify_esp()
        self.process_rekey_response(self.send_rekey_from_initiator())
        self.verify_ipsec_sas(is_rekey=True)
        self.verify_esp()


class TestResponderRekeySiblingChild(TestResponderPsk):
    """A rekey replaces its Child only; the SA IDs of a live sibling stay unique."""

    def test_responder(self):
        super().test_responder()
        child = self.sa.child_sas[0]
        first_ispi = child.ispi
        sa_index = self.vapi.ikev2_sa_dump()[0].sa.sa_index

        # a second Child next to the first one
        child.ispi = (0x10000001).to_bytes(4, "big")
        request = self.create_rekey_request(rekey_notify=False)
        reply = self.send_and_expect(self.pg0, [request], self.pg0)[0]
        ih = self.get_ike_header(reply)
        self.assertEqual(ih[ikev2.IKEv2_payload_Encrypted].next_payload, 33)  # SA
        self.assertEqual(len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index)), 2)
        before = {sa.entry.sad_id for sa in self.vapi.ipsec_sa_dump()}
        self.assertEqual(len(before), 4)

        # rekey the first Child while the second one stays installed
        child.ispi = first_ispi
        request = self.create_rekey_request()
        reply = self.send_and_expect(self.pg0, [request], self.pg0)[0]
        ih = self.get_ike_header(reply)
        self.assertEqual(ih[ikev2.IKEv2_payload_Encrypted].next_payload, 33)  # SA
        self.assertEqual(len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index)), 2)
        after = {sa.entry.sad_id for sa in self.vapi.ipsec_sa_dump()}
        # the sibling keeps its two SAs and the rekeyed Child gets new IDs
        self.assertGreaterEqual(len(after), 4)
        self.assertTrue(after - before, after)
        self.assertGreaterEqual(len(before & after), 2)


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestResponderGreNewChildDeleteOld(TestResponderPsk):
    """Deleting an old Child SA must preserve GRE protected by a newer one."""

    use_transport_mode = True
    gre_tunnel = True

    def setUp(self):
        super().setUp()
        self.gre_if.config_ip4()

    def tearDown(self):
        self.gre_if.unconfig_ip4()
        super().tearDown()

    def test_responder(self):
        super().test_responder()
        VppIpRoute(
            self,
            "1.1.1.2",
            32,
            [VppRoutePath(self.pg0.remote_ip4, self.gre_if.sw_if_index)],
        ).add_vpp_config()
        old_protect = self.vapi.ipsec_tunnel_protect_dump(sw_if_index=self.p.tun_itf)[
            0
        ].tun
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        for _ in range(2):
            old_child = self.sa.child_sas[0]
            self.sa.child_sas[0] = IKEv2ChildSA(
                old_child.local_ts, old_child.remote_ts, True
            )
            self.sa.i_nonce = os.urandom(32)
            self.pg0.add_stream(self.create_rekey_request(rekey_notify=False))
            self.pg0.enable_capture()
            self.pg_start()
            reply = self.pg0.get_capture(1)[0]
            self.assertEqual(self.get_ike_header(reply).exch_type, 36)
            sa_payload = ikev2.IKEv2_payload_SA(
                self.sa.hmac_and_decrypt(self.get_ike_header(reply))
            )
            self.sa.r_nonce = sa_payload[ikev2.IKEv2_payload_Nonce].load
            self.sa.child_sas[0].rspi = sa_payload[ikev2.IKEv2_payload_Proposal].SPI
            self.sa.calc_child_keys()
            self.assertEqual(len(self.vapi.ikev2_sa_dump()), 1)
            new_protect = self.vapi.ipsec_tunnel_protect_dump(
                sw_if_index=self.p.tun_itf
            )[0].tun
            self.assertNotEqual(new_protect.sa_out, old_protect.sa_out)
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 4)

            header = ikev2.IKEv2(
                init_SPI=self.sa.ispi,
                resp_SPI=self.sa.rspi,
                id=self.sa.new_msg_id(),
                flags="Initiator",
                exch_type="INFORMATIONAL",
            )
            delete = ikev2.IKEv2_payload_Delete(
                proto="ESP", SPIsize=4, SPInum=1, SPIs=old_child.ispi
            )
            packet = self.create_packet(
                self.pg0,
                self.encrypt_ike_msg(header, delete, "Delete"),
                self.sa.sport,
                self.sa.dport,
                self.sa.natt,
                self.ip6,
            )
            self.pg0.add_stream(packet)
            self.pg0.enable_capture()
            self.pg_start()
            self.pg0.get_capture(1)
            self.assertEqual(
                self.vapi.ipsec_tunnel_protect_dump(sw_if_index=self.p.tun_itf)[
                    0
                ].tun.sa_out,
                new_protect.sa_out,
            )
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
            self.assertEqual(
                self.vapi.sw_interface_dump(sw_if_index=self.p.tun_itf)[0].flags & 1,
                1,
            )
            outbound = (
                Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
                / IP(src=self.pg1.remote_ip4, dst="1.1.1.2")
                / UDP(sport=2233, dport=1144)
                / Raw(b"GRE replacement")
            )
            received = self.send_and_expect(self.pg1, [outbound], self.pg0)[0]
            self.assertEqual(
                received[ESP].spi, int.from_bytes(self.sa.child_sas[0].ispi, "big")
            )
            child = self.sa.child_sas[0]
            peer_to_vpp = SecurityAssociation(
                ESP,
                spi=int.from_bytes(child.rspi, "big"),
                crypt_algo=self.sa.esp_crypto,
                crypt_key=child.sk_ei,
                auth_algo=self.sa.esp_integ,
                auth_key=child.sk_ai,
            )
            inbound = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac) / (
                peer_to_vpp.encrypt(
                    IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
                    / GRE()
                    / IP(src=self.pg1.local_ip4, dst=self.pg1.remote_ip4)
                    / UDP(sport=1144, dport=2233)
                    / Raw(b"GRE replacement")
                )
            )
            received = self.send_and_expect(self.pg0, [inbound], self.pg1)[0]
            self.assertEqual(received[IP].dst, self.pg1.remote_ip4)
            old_protect = new_protect

        # The next lifetime rekey must also replace the protected outbound SA.
        current_child = self.sa.child_sas[0]
        self.sa.child_sas[0] = IKEv2ChildSA(
            current_child.local_ts, current_child.remote_ts, True
        )
        self.sa.i_nonce = os.urandom(32)
        self.pg0.add_stream(self.create_rekey_request(rekey_spi=current_child.ispi))
        self.pg0.enable_capture()
        self.pg_start()
        reply = self.pg0.get_capture(1)[0]
        self.assertEqual(self.get_ike_header(reply).exch_type, 36)
        renewed_protect = self.vapi.ipsec_tunnel_protect_dump(
            sw_if_index=self.p.tun_itf
        )[0].tun
        self.assertNotEqual(renewed_protect.sa_out, new_protect.sa_out)
        self.vapi.ikev2_plugin_set_sleep_interval(timeout=0.1)
        for _ in range(50):
            if len(self.vapi.ipsec_sa_dump()) == 2:
                break
            time.sleep(0.1)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        self.assertEqual(
            self.vapi.ipsec_tunnel_protect_dump(sw_if_index=self.p.tun_itf)[
                0
            ].tun.sa_out,
            renewed_protect.sa_out,
        )


class TestResponderParallelChildInbound(TestResponderPsk):
    """RFC 7296 2.8: a second parallel Child SA keeps the first one's inbound SA.

    VPP is the responder. The peer adds a parallel Child with the same Traffic
    Selectors. Both children's inbound SAs must stay installed in the tunnel
    protection; deleting one must leave the other able to receive.
    """

    def add_parallel_child(self):
        first = self.sa.child_sas[0]
        new = IKEv2ChildSA(first.local_ts, first.remote_ts, True)
        self.sa.child_sas[0] = new
        self.sa.i_nonce = os.urandom(32)
        self.pg0.add_stream(self.create_rekey_request(rekey_notify=False))
        self.pg0.enable_capture()
        self.pg_start()
        reply = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(reply.exch_type, 36)
        sa_payload = ikev2.IKEv2_payload_SA(self.sa.hmac_and_decrypt(reply))
        new.rspi = sa_payload[ikev2.IKEv2_payload_Proposal].SPI
        return new

    def delete_child(self, child):
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="INFORMATIONAL",
        )
        delete = ikev2.IKEv2_payload_Delete(
            proto="ESP", SPIsize=4, SPInum=1, SPIs=child.ispi
        )
        packet = self.create_packet(
            self.pg0,
            self.encrypt_ike_msg(header, delete, "Delete"),
            self.sa.sport,
            self.sa.dport,
            self.sa.natt,
            self.ip6,
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        return self.get_ike_header(self.pg0.get_capture(1)[0])

    def n_sa_in(self):
        return self.vapi.ipsec_tunnel_protect_dump(sw_if_index=0xFFFFFFFF)[
            0
        ].tun.n_sa_in

    def inbound_spis(self):
        """SPIs of the installed inbound SAs. VPP's inbound SA carries the SPI
        VPP chose, which the peer (the test, acting as initiator) tracks as the
        Child's rspi."""
        inbound = VppEnum.vl_api_ipsec_sad_flags_t.IPSEC_API_SAD_FLAG_IS_INBOUND
        return {
            sa.entry.spi for sa in self.vapi.ipsec_sa_dump() if sa.entry.flags & inbound
        }

    def test_responder(self):
        super().test_responder()
        first = self.sa.child_sas[0]
        self.assertEqual(self.n_sa_in(), 1)

        second = self.add_parallel_child()
        sa_index = self.vapi.ikev2_sa_dump()[0].sa.sa_index
        self.assertEqual(len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index)), 2)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 4)
        # RFC 7296 2.8: both Children's inbound SAs must stay protected, not just
        # the count: the first Child's own inbound SA must be present.
        self.assertEqual(self.n_sa_in(), 2)
        self.assertEqual(
            self.inbound_spis(),
            {int.from_bytes(first.rspi, "big"), int.from_bytes(second.rspi, "big")},
        )

        # Deleting the first Child must leave the second able to receive.
        self.delete_child(first)
        self.assertEqual(self.n_sa_in(), 1)
        self.assertEqual(self.inbound_spis(), {int.from_bytes(second.rspi, "big")})
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        self.sa.child_sas[0] = second


class TestResponderRekeyParallelChild(TestResponderParallelChildInbound):
    """RFC 7296 1.3.3: a rekey replaces the Child named by REKEY_SA, not childs[0]."""

    def child_ispis(self):
        sa_index = self.vapi.ikev2_sa_dump()[0].sa.sa_index
        return {
            c.child_sa.i_spi.to_bytes(4, "big")
            for c in self.vapi.ikev2_child_sa_dump(sa_index=sa_index)
        }

    def rekey_child(self, old_child):
        replacement = IKEv2ChildSA(old_child.local_ts, old_child.remote_ts, True)
        self.sa.child_sas[0] = replacement
        self.sa.i_nonce = os.urandom(32)
        self.pg0.add_stream(
            self.create_rekey_request(rekey_notify=True, rekey_spi=old_child.ispi)
        )
        self.pg0.enable_capture()
        self.pg_start()
        reply = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(reply.exch_type, 36)
        sa_payload = ikev2.IKEv2_payload_SA(self.sa.hmac_and_decrypt(reply))
        replacement.rspi = sa_payload[ikev2.IKEv2_payload_Proposal].SPI
        return replacement

    def test_responder(self):
        super(TestResponderParallelChildInbound, self).test_responder()
        a_ispi = self.sa.child_sas[0].ispi
        second = self.add_parallel_child()
        b_ispi = second.ispi
        self.assertEqual(self.child_ispis(), {a_ispi, b_ispi})

        replacement = self.rekey_child(second)

        # The rekey must replace the second Child and leave the first in place.
        ispis = self.child_ispis()
        self.assertIn(a_ispi, ispis)
        self.assertIn(replacement.ispi, ispis)
        self.assertNotIn(b_ispi, ispis)
        # The first Child, the new one, and the old one kept for the grace.
        self.assertEqual(self.n_sa_in(), 3)
        self.sa.child_sas[0] = replacement


class TestResponderRekeyOldSaGrace(TestResponderRekeyParallelChild):
    """RFC 7296 2.8: the old inbound SA is removed after the grace with >1 Child."""

    def test_responder(self):
        super(TestResponderParallelChildInbound, self).test_responder()
        first = self.sa.child_sas[0]
        a_ispi = first.ispi
        second = self.add_parallel_child()
        replacement = self.rekey_child(second)
        # Grace window: first (2) + new (2) + old inbound (1) = 5 SAs, 3 inbound.
        self.assertEqual(self.n_sa_in(), 3)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 5)

        # After the grace the old inbound SA must be removed and unlocked, not
        # leaked just because a second Child is present.
        self.vapi.ikev2_plugin_set_sleep_interval(timeout=0.1)
        deadline = time.time() + 15
        while time.time() < deadline and self.n_sa_in() != 2:
            time.sleep(0.2)
        self.assertEqual(self.n_sa_in(), 2)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 4)
        self.assertEqual(self.child_ispis(), {a_ispi, replacement.ispi})
        # The removed SA must be the old one; the first Child and the new one stay.
        self.assertEqual(
            self.inbound_spis(),
            {
                int.from_bytes(first.rspi, "big"),
                int.from_bytes(replacement.rspi, "big"),
            },
        )
        self.sa.child_sas[0] = replacement


class TestResponderChildSaLimit(TestResponderParallelChildInbound):
    """RFC 7296 1.3: refuse a Child SA past the tunnel protection capacity.

    Protection holds ITP_MAX_N_SA_IN (4) inbound SAs and a rekey needs one for
    its grace period, so the responder keeps at most three Child SAs. A fourth
    gets NO_ADDITIONAL_SAS, no live Child loses its inbound SA, the
    retransmission gets the same answer, and a Delete frees room again.
    """

    limit = 3

    def child_request(self, spi, **kwargs):
        self.sa.child_sas[0].ispi = spi.to_bytes(4, "big")
        self.sa.i_nonce = os.urandom(32)
        return self.create_rekey_request(**kwargs)

    def send_child_request(self, request):
        return self.get_ike_header(
            self.send_and_expect(self.pg0, [request], self.pg0)[0]
        )

    def fill_to_limit(self):
        for slot in range(1, self.limit):
            reply = self.send_child_request(
                self.child_request(0x10000000 + slot, rekey_notify=False)
            )
            self.assertEqual(reply[ikev2.IKEv2_payload_Encrypted].next_payload, 33)
        sa_index = self.vapi.ikev2_sa_dump()[0].sa.sa_index
        self.assertEqual(
            len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index)), self.limit
        )
        self.assertEqual(self.n_sa_in(), self.limit)
        return sa_index

    def test_responder(self):
        super(TestResponderParallelChildInbound, self).test_responder()
        sa_index = self.fill_to_limit()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2 * self.limit)
        inbound = self.inbound_spis()

        request = self.child_request(0x10000800, rekey_notify=False)
        for _ in range(2):
            reply = self.send_child_request(request)
            self.assertIn("Response", reply.flags)
            self.assertEqual(reply.id, self.get_ike_header(request).id)
            self.assertEqual(reply[ikev2.IKEv2_payload_Encrypted].next_payload, 41)
            notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
            self.assertEqual(notify.type, 35)  # NO_ADDITIONAL_SAS
            self.assertEqual(
                len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index)), self.limit
            )
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2 * self.limit)
            self.assertEqual(self.inbound_spis(), inbound)

        # A Delete frees room for one more Child SA.
        self.sa.child_sas[0].ispi = (0x10000001).to_bytes(4, "big")
        self.delete_child(self.sa.child_sas[0])
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2 * (self.limit - 1))
        reply = self.send_child_request(
            self.child_request(0x10000801, rekey_notify=False)
        )
        self.assertEqual(reply[ikev2.IKEv2_payload_Encrypted].next_payload, 33)
        self.assertEqual(
            len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index)), self.limit
        )
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2 * self.limit)


class TestResponderChildSaLimitRekey(TestResponderChildSaLimit):
    """At the Child SA limit a rekey still fits: one inbound slot is kept free."""

    def test_responder(self):
        super(TestResponderParallelChildInbound, self).test_responder()
        self.fill_to_limit()
        reply = self.send_child_request(
            self.child_request(
                0x10000900, rekey_notify=True, rekey_spi=(0x10000002).to_bytes(4, "big")
            )
        )
        self.assertEqual(reply[ikev2.IKEv2_payload_Encrypted].next_payload, 33)
        # Three live Child SAs plus the old inbound SA kept for the grace.
        self.assertEqual(self.n_sa_in(), self.limit + 1)


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestResponderGreTunnelMode(TestResponderRekey):
    """test ikev2 responder - tunnel mode on GRE, IKE_AUTH and rekey"""

    gre_tunnel = True


class TestResponderRekeyRepeat(TestResponderRekey):
    """test ikev2 responder - rekey repeat"""

    vpp_worker_count = 2

    def test_responder(self):
        super(TestResponderRekeyRepeat, self).test_responder()

        # The sleep interval for this test is set to 0.1 seconds instead of the default 2 seconds.
        # This change is necessary because the test verifies the expiration of old IPsec SAs
        # (self.fail("old IPsec SA not expired")) within a strict timeframe. A longer sleep
        # interval, such as 2 seconds, would significantly delay the loop iterations, reducing
        # the granularity of checks for SA expiration and increasing the risk of false failures.
        #
        # By setting the sleep interval to 0.1 seconds:
        # - The test can perform frequent checks for the status of IPsec SAs, ensuring timely
        #   detection of their expiration.
        # - It reduces the likelihood of the test prematurely failing due to missing an SA
        #   expiration event caused by coarse-grained timing checks.
        #
        # This adjustment enhances test stability and ensures accurate validation of the
        # expiration behavior under the conditions specified by the test.
        self.vapi.ikev2_plugin_set_sleep_interval(timeout=0.1)
        # rekey request is not accepted until old IPsec SA is expired
        capture = self.send_rekey_from_initiator()
        ih = self.get_ike_header(capture[0])
        plain = self.sa.hmac_and_decrypt(ih)
        notify = ikev2.IKEv2_payload_Notify(plain)
        self.assertEqual(notify.type, 43)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 3)
        # rekey request is accepted after old IPsec SA was expired
        for _ in range(50):
            if len(self.vapi.ipsec_sa_dump()) != 3:
                break
            time.sleep(0.2)
        else:
            self.fail("old IPsec SA not expired")
        self.process_rekey_response(self.send_rekey_from_initiator())
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas(sa_count=3)


class TestResponderRekeyKEX(TestResponderRekey):
    """test ikev2 responder - rekey with key exchange"""

    WITH_KEX = True
    vpp_worker_count = 2


class TestResponderRekeyKEXEcp384(TestResponderRekeyKEX):
    """test ikev2 responder - rekey with key exchange, ecp384"""

    def config_tc(self):
        self.config_params({"ike-dh": "384randECPgr"})


class TestResponderRekeyRepeatKEX(TestResponderRekeyRepeat):
    """test ikev2 responder - rekey repeat with key exchange"""

    WITH_KEX = True
    vpp_worker_count = 2


class TestResponderRekeySA(TestResponderPsk):
    """test ikev2 responder - rekey IKE SA"""

    vpp_worker_count = 2

    def send_rekey_from_initiator(self, newsa):
        packet = self.create_sa_rekey_request(
            spi=newsa.ispi,
            dh_pub_key=newsa.my_dh_pub_key,
            nonce=newsa.i_nonce,
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        return capture

    def process_rekey_response(self, newsa, capture):
        ih = self.get_ike_header(capture[0])
        plain = self.sa.hmac_and_decrypt(ih)
        sa = ikev2.IKEv2_payload_SA(plain)
        prop = sa[ikev2.IKEv2_payload_Proposal]
        newsa.rspi = prop.SPI
        newsa.r_nonce = sa[ikev2.IKEv2_payload_Nonce].load
        newsa.r_dh_data = sa[ikev2.IKEv2_payload_KE].load
        newsa.complete_dh_data()
        newsa.calc_keys(sk_d=self.sa.sk_d)
        newsa.child_sas = self.sa.child_sas
        self.sa.child_sas = []

    def test_responder(self):
        super(TestResponderRekeySA, self).test_responder()
        newsa = self.sa.clone(self, spi=os.urandom(8))
        newsa.generate_dh_data()
        capture = self.send_rekey_from_initiator(newsa)
        self.process_rekey_response(newsa, capture)
        self.verify_ike_sas(is_rekey=True)
        self.assert_counter(1, "rekey_req", "ip4")
        r = self.vapi.ikev2_sa_dump()
        self.assertEqual(r[1].sa.stats.n_rekey_req, 1)
        self.initiate_del_sa_from_initiator()
        self.sa = newsa
        self.verify_ike_sas()


class TestResponderVppRekeySA(TestResponderPsk):
    """VPP, the responder of the IKE SA, rekeys it and is the initiator of
    the new one (RFC 7296 section 2.18)"""

    vpp_worker_count = 2
    rekey_timeout = None

    def request_ike_sa_rekey(self):
        TestInitiatorRekeyIkeSA.request_ike_sa_rekey(self)

    def rekey_requested(self):
        pass

    def initiate_del_sa_from_initiator(self):
        """VPP is the initiator of the new IKE SA and deletes it"""
        TemplateInitiator.initiate_del_sa_from_initiator(self)

    def test_responder(self):
        super().test_responder()
        TestInitiatorRekeyIkeSA.rekey_ike_sa_from_vpp(self)
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas()


class TestResponderVrf(TestResponderPsk, Ikev2Params):
    """test ikev2 responder - non-default table id"""

    @classmethod
    def setUpClass(cls):
        import scapy.contrib.ikev2 as _ikev2

        globals()["ikev2"] = _ikev2
        super(IkePeer, cls).setUpClass()

        cls.create_pg_interfaces(range(1))
        cls.vapi.cli("ip table add 1")
        cls.vapi.cli("set interface ip table pg0 1")
        for i in cls.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.resolve_arp()
            i.config_ip6()
            i.resolve_ndp()

    def config_tc(self):
        self.config_params({"dpd_disabled": False})

    def test_responder(self):
        # Set liveness with reasonable max_retries to prevent SA deletion during test
        # (2 seconds * 10 retries = 20 seconds timeout, sufficient for test to complete)
        self.vapi.ikev2_profile_set_liveness(period=2, max_retries=10)
        super(TestResponderVrf, self).test_responder()
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.get_vpp_capture(timeout=5)
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        plain = self.sa.hmac_and_decrypt(ih)
        self.assertEqual(plain, b"")


class TestResponderRsaSign(TemplateResponder, Ikev2Params):
    """test ikev2 responder - cert based auth"""

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "udp_encap": True,
                "auth": "rsa-sig",
                "server-key": "server-key.pem",
                "client-key": "client-key.pem",
                "client-cert": "client-cert.pem",
                "server-cert": "server-cert.pem",
            }
        )


def make_test_cert(subject_key, name, issuer=None, dns=None):
    """a certificate for name, a CA one without issuer"""
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_cert, issuer_key = issuer or (None, subject_key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True
        )
    )
    if dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


class PeerCA:
    """VPP verifies the certificate the test sends with a CA, RFC 7296
    section 3.6, instead of a configured certificate of the test"""

    # the name in the certificate of the test, its identity when it matches
    cert_dns = None
    # the certificate is issued by the CA VPP has
    trusted_issuer = True
    # the test sends its certificate
    sends_cert = True

    def setUp(self):
        super().setUp()
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = make_test_cert(ca_key, "IKEv2 test CA")
        issuer = (ca, ca_key)
        if not self.trusted_issuer:
            other_key = ec.generate_private_key(ec.SECP256R1())
            issuer = (make_test_cert(other_key, "other CA"), other_key)
        cert = make_test_cert(
            self.sa.priv_key, self.cert_dns, issuer=issuer, dns=self.cert_dns
        )
        if self.sends_cert:
            self.test_certs = (cert.public_bytes(Encoding.DER),)
        ca_file = os.path.join(self.tempdir, "ca.pem")
        with open(ca_file, "wb") as f:
            f.write(ca.public_bytes(Encoding.PEM))
        self.vapi.ikev2_profile_set_auth_ca(
            name=self.p.profile_name, auth_method=1, ca_file=ca_file
        )


class TestResponderPeerCA(PeerCA, TestResponderRsaSign):
    """test ikev2 responder - the certificate of the peer is verified with
    a CA"""

    cert_dns = "roadwarrior.example.com"


class TestResponderPeerCARejected(PeerCA, TestResponderRsaSign):
    """A certificate for another identity is rejected; base of the cases
    the responder answers with AUTHENTICATION_FAILED"""

    cert_dns = "other.example.com"

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def verify_sa_auth_resp(self, packet):
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.exch_type, 35)  # IKE_AUTH
        self.assertIn("Response", ih.flags)
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(notify.type, 24)  # AUTHENTICATION_FAILED

    def test_responder(self):
        self.send_sa_init_req()
        self.send_sa_auth()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestResponderPeerCAUntrusted(TestResponderPeerCARejected):
    """A certificate of another CA is rejected"""

    cert_dns = "roadwarrior.example.com"
    trusted_issuer = False


class TestResponderPeerCANoCert(TestResponderPeerCARejected):
    """A peer which sends no certificate is rejected"""

    cert_dns = "roadwarrior.example.com"
    sends_cert = False


class TestResponderLocalCert(TestResponderRsaSign):
    """test ikev2 responder - the certificate of VPP goes with its AUTH"""

    send_local_cert = True


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestResponderUdpEncapTransportMode(TestResponderRsaSign):
    """test ikev2 responder - USE_TRANSPORT_MODE declined with UDP encap"""

    use_transport_mode = True
    gre_tunnel = True


class Test_IKE_AES_CBC_128_SHA256_128_MODP2048_ESP_AES_CBC_192_SHA_384_192(
    TemplateResponder, Ikev2Params
):
    """
    IKE:AES_CBC_128_SHA256_128,DH=modp2048 ESP:AES_CBC_192_SHA_384_192
    """

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "ike-crypto": ("AES-CBC", 16),
                "ike-integ": "SHA2-256-128",
                "esp-crypto": ("AES-CBC", 24),
                "esp-integ": "SHA2-384-192",
                "ike-dh": "2048MODPgr",
                "nonce": os.urandom(256),
                "no_idr_in_auth": True,
            }
        )


class TestAES_CBC_128_SHA256_128_MODP3072_ESP_AES_GCM_16(
    TemplateResponder, Ikev2Params
):
    """
    IKE:AES_CBC_128_SHA256_128,DH=modp3072 ESP:AES_GCM_16
    """

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "ike-crypto": ("AES-CBC", 32),
                "ike-integ": "SHA2-256-128",
                "esp-crypto": ("AES-GCM-16ICV", 32),
                "esp-integ": "NULL",
                "ike-dh": "3072MODPgr",
            }
        )


class TestAES_GCM_16_256_ECP256_ESP_AES_GCM_16(TemplateResponder, Ikev2Params):
    """
    IKE:AES_GCM_16_256,DH=ecp256 ESP:AES_GCM_16 (RFC 5903 shared secret)
    """

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "esp-crypto": ("AES-GCM-16ICV", 32),
                "esp-integ": "NULL",
                "ike-dh": "256randECPgr",
            }
        )


class TestAES_CBC_256_SHA256_128_ECP384_ESP_AES_GCM_16(TemplateResponder, Ikev2Params):
    """
    IKE:AES_CBC_256_SHA256_128,DH=ecp384 ESP:AES_GCM_16 (RFC 5903 shared secret)
    """

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "ike-crypto": ("AES-CBC", 32),
                "ike-integ": "SHA2-256-128",
                "esp-crypto": ("AES-GCM-16ICV", 32),
                "esp-integ": "NULL",
                "ike-dh": "384randECPgr",
            }
        )


class TestAES_CBC_128_SHA256_128_MODP3072_ESP_CHACHA20_POLY1305(
    TemplateResponder, Ikev2Params
):
    """
    IKE:AES_CBC_128_SHA256_128,DH=modp3072 ESP:CHACHA20_POLY1305
    """

    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "ike-crypto": ("AES-CBC", 32),
                "ike-integ": "SHA2-256-128",
                "esp-crypto": ("CHACHA20-POLY1305", 32),
                "esp-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "esp_transforms": {
                    "crypto_alg": VppEnum.vl_api_ipsec_crypto_alg_t.IPSEC_API_CRYPTO_ALG_CHACHA20_POLY1305,
                    "crypto_key_size": 256,
                    "integ_alg": 0,
                },
            }
        )


class Test_IKE_AES_GCM_16_256(TemplateResponder, Ikev2Params):
    """
    IKE:AES_GCM_16_256
    """

    IKE_NODE_SUFFIX = "ip6"
    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "del_sa_from_responder": True,
                "ip6": True,
                "natt": True,
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "2048MODPgr",
                "loc_ts": {"start_addr": "ab:cd::0", "end_addr": "ab:cd::10"},
                "rem_ts": {"start_addr": "11::0", "end_addr": "11::100"},
            }
        )


class Test_IKE_CHACHA20_POLY1305_256(TemplateResponder, Ikev2Params):
    """
    IKE:CHACHA20_POLY1305_256
    """

    IKE_NODE_SUFFIX = "ip6"
    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "del_sa_from_responder": True,
                "ip6": True,
                "natt": True,
                "ike-crypto": ("CHACHA20-POLY1305", 32),
                "ike-integ": "NULL",
                "ike-dh": "2048MODPgr",
                "ike_transforms": {
                    "crypto_alg": 28,
                    "crypto_key_size": 256,
                    "integ_alg": 0,
                    "dh_group": 14,
                },
                "loc_ts": {"start_addr": "ab:cd::0", "end_addr": "ab:cd::10"},
                "rem_ts": {"start_addr": "11::0", "end_addr": "11::100"},
            }
        )


class Test_IKE_AES_GCM_16_256_CURVE25519(TemplateResponder, Ikev2Params):
    """
    IKE:AES_GCM_16_256,DH=curve25519
    """

    IKE_NODE_SUFFIX = "ip6"
    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "del_sa_from_responder": True,
                "ip6": True,
                "natt": True,
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "CURVE25519gr",
                "ike_transforms": {
                    "crypto_alg": 20,
                    "crypto_key_size": 256,
                    "integ_alg": 0,
                    "dh_group": 31,
                },
                "loc_ts": {"start_addr": "ab:cd::0", "end_addr": "ab:cd::10"},
                "rem_ts": {"start_addr": "11::0", "end_addr": "11::100"},
            }
        )


class Test_IKE_AES_GCM_16_256_CURVE448(TemplateResponder, Ikev2Params):
    """
    IKE:AES_GCM_16_256,DH=curve448
    """

    IKE_NODE_SUFFIX = "ip6"
    vpp_worker_count = 2

    def config_tc(self):
        self.config_params(
            {
                "del_sa_from_responder": True,
                "ip6": True,
                "natt": True,
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "CURVE448gr",
                "ike_transforms": {
                    "crypto_alg": 20,
                    "crypto_key_size": 256,
                    "integ_alg": 0,
                    "dh_group": 32,
                },
                "loc_ts": {"start_addr": "ab:cd::0", "end_addr": "ab:cd::10"},
                "rem_ts": {"start_addr": "11::0", "end_addr": "11::100"},
            }
        )


class TestInitiatorRekeyInstallFailure(TestInitiatorPsk):
    """RFC 7296 2.21: a failed rekey-response install sends a Delete for the SA.

    VPP initiates a Child SA rekey. The peer accepts, but installing the new
    Child SA fails (here forced with a colliding SA id). The peer has installed
    its side, so VPP must clean up by sending a Delete for the new Child SA
    rather than silently dropping it.
    """

    vpp_worker_count = 2

    def test_initiator(self):
        super(TestInitiatorRekeyInstallFailure, self).test_initiator()

        # The Child's outbound SA id (top bits 0x80000000) encodes its thread
        # and SA index; the rekey's new Child takes the next slot, id + 1.
        local_id = next(
            sa.entry.sad_id
            for sa in self.vapi.ipsec_sa_dump()
            if sa.entry.sad_id & 0xC0000000 == 0x80000000
        )
        VppIpsecSA(
            self,
            local_id + 1,
            0x5555,
            VppEnum.vl_api_ipsec_integ_alg_t.IPSEC_API_INTEG_ALG_SHA1_96,
            b"C91KUR9GYMm5GfkEvNjX",
            VppEnum.vl_api_ipsec_crypto_alg_t.IPSEC_API_CRYPTO_ALG_AES_CBC_128,
            b"JPjyOWBciTmuwbBr",
            VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_ESP,
        ).add_vpp_config()

        ispi = int.from_bytes(self.sa.child_sas[0].ispi, "little")
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        req = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(req.exch_type, 36)
        sa_pay = ikev2.IKEv2_payload_SA(self.sa.hmac_and_decrypt(req))
        new_spi = sa_pay[ikev2.IKEv2_payload_Proposal].SPI

        self.sa.i_nonce = sa_pay[ikev2.IKEv2_payload_Nonce].load
        self.sa.r_nonce = self.sa.i_nonce
        self.sa.child_sas[0].ispi = new_spi
        self.sa.child_sas[0].rspi = new_spi
        self.sa.calc_child_keys()
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            flags="Response",
            exch_type=36,
            id=req.id,
            next_payload="Encrypted",
        )
        resp = self.encrypt_ike_msg(header, sa_pay, "SA")
        packet = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )

        # The install fails; RFC 7296 2.21 requires a Delete for the new Child SA.
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        reply = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(reply.exch_type, 37)  # INFORMATIONAL
        self.assertIn("Initiator", reply.flags)
        self.assertNotIn("Response", reply.flags)
        delete = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(delete.proto, 3)  # ESP
        self.assertEqual(delete.SPIs, new_spi)
        # The original Child SA is untouched: two SAs plus the colliding one.
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 3)


class TestInitiatorAuthInstallFailure(TestInitiatorPsk):
    """RFC 7296 2.21.2: a failed first Child SA install keeps the IKE SA.

    The peer accepts the Child SA in IKE_AUTH and installs its side. Installing
    it in VPP fails (forced with colliding SA ids), so VPP closes the half the
    peer holds with a Delete (section 1.4.1) and keeps the IKE SA.
    """

    def test_initiator(self):
        # Outbound and inbound ids of the first Child of the first IKE SA.
        for sa_id in (0x80000000, 0xC0000000):
            VppIpsecSA(
                self,
                sa_id,
                0x5555 + (sa_id >> 30),
                VppEnum.vl_api_ipsec_integ_alg_t.IPSEC_API_INTEG_ALG_SHA1_96,
                b"C91KUR9GYMm5GfkEvNjX",
                VppEnum.vl_api_ipsec_crypto_alg_t.IPSEC_API_CRYPTO_ALG_AES_CBC_128,
                b"JPjyOWBciTmuwbBr",
                VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_ESP,
            ).add_vpp_config()
        self.initiate_sa_init()
        self.sa.auth_init()
        self.sa.calc_child_keys()
        self.pg0.enable_capture()
        self.send_auth_response()
        request = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(request.exch_type, 37)  # INFORMATIONAL
        self.assertIn("Initiator", request.flags)
        self.assertNotIn("Response", request.flags)
        delete = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(request))
        self.assertEqual(delete.proto, 3)  # ESP
        self.assertEqual(delete.SPIs, self.sa.child_sas[0].ispi)
        # Only the two colliding SAs exist; the IKE SA stays without a Child.
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        sas = self.vapi.ikev2_sa_dump()
        self.assertEqual(len(sas), 1)
        self.assertEqual(
            len(self.vapi.ikev2_child_sa_dump(sa_index=sas[0].sa.sa_index)), 0
        )
        # A duplicate of the IKE_AUTH response is ignored.
        self.sa.msg_id -= 1
        self.send_auth_response()
        self.pg0.assert_nothing_captured(remark="duplicate IKE_AUTH processed")
        self.assert_counter(1, "ike_req_ignore", "ip4")
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        self.assertEqual(
            len(self.vapi.ikev2_child_sa_dump(sa_index=sas[0].sa.sa_index)), 0
        )

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()


class TestInitiatorKeepaliveMsg(TestInitiatorPsk):
    """
    Test for keep alive messages
    """

    vpp_worker_count = 2

    def send_empty_req_from_responder(self):
        packet = self.create_empty_request()
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.id, self.sa.msg_id)
        plain = self.sa.hmac_and_decrypt(ih)
        self.assertEqual(plain, b"")
        self.assert_counter(1, "keepalive", "ip4")
        r = self.vapi.ikev2_sa_dump()
        self.assertEqual(1, r[0].sa.stats.n_keepalives)
        r = self.vapi.ikev2_sa_v2_dump()
        self.assertEqual(1, r[0].sa.stats.n_keepalives)

    def test_initiator(self):
        super(TestInitiatorKeepaliveMsg, self).test_initiator()
        self.send_empty_req_from_responder()


class TestInitiatorInvalidModp(TestInitiatorPsk):
    """An invalid MODP response must not cause an IKE_AUTH request."""

    invalid_ke_length = None
    append_ke_byte = False

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_initiator(self):
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_sa_init(name=self.p.profile_name)
        self.verify_sa_init_request(self.pg0.get_capture(1)[0])
        length = self.invalid_ke_length
        if length is None:
            length = len(self.sa.my_dh_pub_key)
        key = self.sa.my_dh_pub_key + b"\x00" if self.append_ke_byte else bytes(length)
        response = self.create_init_response(dh_pub_key=key)
        self.send_and_assert_no_replies(self.pg0, response)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestResponderChildAfterTsUnacceptable(TestResponderPsk):
    """A CREATE_CHILD_SA after a refused first Child SA is answered.

    IKE_AUTH succeeds but the traffic selectors are unacceptable, so the IKE SA
    is established without a Child SA (RFC 7296 section 2.21.2). A later
    request on that IKE SA must get a response (section 2.21.3).
    """

    def test_responder(self):
        self.send_sa_init_req()
        plain, first_payload = self.generate_auth_payload(last_payload="Notify")
        plain = plain / self.last_notify("INITIAL_CONTACT")
        tsi = plain[ikev2.IKEv2_payload_TSi]
        tsi.traffic_selector = [ts.copy() for ts in tsi.traffic_selector]
        tsi.traffic_selector[0].starting_address_v4 = "10.1.0.0"
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="IKE_AUTH",
        )
        packet = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, plain, first_payload)
        )
        reply = self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(notify.type, 38)  # TS_UNACCEPTABLE
        self.assertIn(ikev2.IKEv2_payload_AUTH, notify)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)

        child, _ = self.generate_auth_payload()
        proposal = child[ikev2.IKEv2_payload_Proposal].copy()
        proposal.SPI = os.urandom(4)
        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        request = (
            ikev2.IKEv2_payload_Nonce(load=os.urandom(32), next_payload="SA")
            / ikev2.IKEv2_payload_SA(prop=proposal, next_payload="TSi")
            / ikev2.IKEv2_payload_TSi(
                number_of_TSs=len(tsi), traffic_selector=tsi, next_payload="TSr"
            )
            / ikev2.IKEv2_payload_TSr(number_of_TSs=len(tsr), traffic_selector=tsr)
        )
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="CREATE_CHILD_SA",
        )
        packet = self.create_packet(
            self.pg0, self.encrypt_ike_msg(header, request, "Nonce")
        )
        reply = self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])
        self.assertEqual(reply.exch_type, 36)  # CREATE_CHILD_SA
        self.assertIn("Response", reply.flags)
        self.assertEqual(reply.id, header.id)


@unittest.skipIf(
    "gre" in config.excluded_plugins, "Exclude tests depending on GRE plugin"
)
class TestResponderChildDeleteFailure(TestResponderPsk):
    """A failed Child SA batch Delete is refused and can be repeated.

    RFC 7296 section 1.4 requires a response to every INFORMATIONAL request;
    section 2.25 gives TEMPORARY_FAILURE for a request that cannot be
    completed right now.
    """

    use_transport_mode = True
    gre_tunnel = True

    def protected_sa_out(self):
        protect = self.vapi.ipsec_tunnel_protect_dump(sw_if_index=self.p.tun_itf)
        return protect[0].tun.sa_out

    def child_count(self):
        sa_index = self.vapi.ikev2_sa_dump()[0].sa.sa_index
        return len(self.vapi.ikev2_child_sa_dump(sa_index=sa_index))

    def add_child(self):
        current = self.sa.child_sas[0]
        self.sa.child_sas[0] = IKEv2ChildSA(current.local_ts, current.remote_ts, True)
        self.sa.i_nonce = os.urandom(32)
        self.pg0.add_stream(self.create_rekey_request(rekey_notify=False))
        self.pg0.enable_capture()
        self.pg_start()
        reply = self.pg0.get_capture(1)[0]
        sa_payload = ikev2.IKEv2_payload_SA(
            self.sa.hmac_and_decrypt(self.get_ike_header(reply))
        )
        self.sa.child_sas[0].rspi = sa_payload[ikev2.IKEv2_payload_Proposal].SPI
        return self.sa.child_sas[0]

    def test_responder(self):
        super().test_responder()
        first_child = self.sa.child_sas[0]
        survivor_id = self.protected_sa_out()
        survivor = next(
            sa.entry
            for sa in self.vapi.ipsec_sa_dump()
            if sa.entry.sad_id == survivor_id
        )
        second_child = self.add_child()
        third_child = self.add_child()
        current_id = self.protected_sa_out()
        self.assertNotEqual(current_id, survivor_id)
        self.assertEqual(self.child_count(), 3)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 6)

        # Removing the survivor's outbound SA makes the second Delete fail.
        self.vapi.ipsec_sad_entry_del(id=survivor_id)

        def delete_request():
            header = ikev2.IKEv2(
                init_SPI=self.sa.ispi,
                resp_SPI=self.sa.rspi,
                id=self.sa.new_msg_id(),
                flags="Initiator",
                exch_type="INFORMATIONAL",
            )
            delete = ikev2.IKEv2_payload_Delete(
                proto="ESP",
                SPIsize=4,
                SPInum=2,
                SPIs=second_child.ispi + third_child.ispi,
            )
            return self.create_packet(
                self.pg0,
                self.encrypt_ike_msg(header, delete, "Delete"),
                self.sa.sport,
                self.sa.dport,
                self.sa.natt,
                self.ip6,
            )

        # The second pass is a retransmission and gets the same refusal.
        request = delete_request()
        for _ in range(2):
            self.pg0.add_stream(request)
            self.pg0.enable_capture()
            self.pg_start()
            reply = self.get_ike_header(self.pg0.get_capture(1)[0])
            self.assertEqual(reply.exch_type, 37)
            self.assertEqual(reply.id, self.sa.msg_id)
            notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
            self.assertEqual(notify.type, 43)  # TEMPORARY_FAILURE
            self.assertEqual(self.protected_sa_out(), current_id)
            # Only the second Child is released; the third keeps its two SAs.
            self.assertEqual(len(self.vapi.ipsec_sa_dump()), 3)
            self.assertEqual(self.child_count(), 3)

        VppIpsecSA(
            self,
            survivor_id,
            survivor.spi,
            survivor.integrity_algorithm,
            survivor.integrity_key.data[: survivor.integrity_key.length],
            survivor.crypto_algorithm,
            survivor.crypto_key.data[: survivor.crypto_key.length],
            survivor.protocol,
        ).add_vpp_config()

        # The retry is a new request.
        self.pg0.add_stream(delete_request())
        self.pg0.enable_capture()
        self.pg_start()
        reply = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(reply.exch_type, 37)
        deleted = ikev2.IKEv2_payload_Delete(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(deleted.SPIs, second_child.rspi + third_child.rspi)
        self.assertEqual(self.protected_sa_out(), survivor_id)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 2)
        self.assertEqual(self.child_count(), 1)
        self.sa.child_sas[0] = first_child


class TestInitiatorUnusableSigningKey(TemplateInitiator, Ikev2Params):
    """A local key that cannot sign must not cause an IKE_AUTH request."""

    def config_tc(self):
        self.config_params(
            {
                "is_initiator": False,  # seen from test case perspective
                # thus vpp is initiator
                "auth": "rsa-sig",
                "server-key": "server-key.pem",
                "client-key": "client-key.pem",
                "client-cert": "client-cert.pem",
                "server-cert": "server-cert.pem",
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # "aes-gcm-16"
                    "crypto_key_size": 256,
                    "dh_group": 15,  # "modp-3072"
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # "aes-cbc"
                    "crypto_key_size": 256,
                    # "hmac-sha2-256-128"
                    "integ_alg": 12,
                },
                "responder_hostname": {
                    "hostname": "vpp.responder.org",
                    "sw_if_index": self.pg0.sw_if_index,
                },
            }
        )

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_initiator(self):
        # An Ed25519 key cannot produce the digest-then-sign signature of the
        # RSA digital signature method, so signing the AUTH payload fails.
        key_file = os.path.join(self.tempdir, "ed25519-key.pem")
        with open(key_file, "wb") as f:
            f.write(
                Ed25519PrivateKey.generate().private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                )
            )
        self.vapi.ikev2_set_local_key(key_file=key_file)

        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_sa_init(name=self.p.profile_name)
        self.verify_sa_init_request(self.pg0.get_capture(1)[0])
        self.send_and_assert_no_replies(self.pg0, self.create_init_response())
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestResponderUnusableSigningKey(TestResponderRsaSign):
    """A local key that cannot sign makes the responder fail authentication."""

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def verify_sa_auth_resp(self, packet):
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.exch_type, 35)  # IKE_AUTH
        self.assertIn("Response", ih.flags)
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(notify.type, 24)  # AUTHENTICATION_FAILED
        self.assertFalse(notify.haslayer(ikev2.IKEv2_payload_AUTH))

    def test_responder(self):
        key_file = os.path.join(self.tempdir, "ed25519-key.pem")
        with open(key_file, "wb") as f:
            f.write(
                Ed25519PrivateKey.generate().private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                )
            )
        self.vapi.ikev2_set_local_key(key_file=key_file)

        self.send_sa_init_req()
        self.send_sa_auth()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestInitiatorDigitalSignature(TemplateInitiator, Ikev2Params):
    """RFC 7427: the initiator announces hashes and signs with method 14."""

    def config_tc(self):
        self.config_params(
            {
                "is_initiator": False,  # seen from test case perspective
                # thus vpp is initiator
                "auth": "rsa-sig",
                "server-key": "server-key.pem",
                "client-key": "client-key.pem",
                "client-cert": "client-cert.pem",
                "server-cert": "server-cert.pem",
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # "aes-gcm-16"
                    "crypto_key_size": 256,
                    "dh_group": 15,  # "modp-3072"
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # "aes-cbc"
                    "crypto_key_size": 256,
                    # "hmac-sha2-256-128"
                    "integ_alg": 12,
                },
                "responder_hostname": {
                    "hostname": "vpp.responder.org",
                    "sw_if_index": self.pg0.sw_if_index,
                },
            }
        )
        self.sa.sig_hashes = b"\x00\x02\x00\x03\x00\x04"

    def verify_sa_auth_req(self, packet):
        super().verify_sa_auth_req(packet)
        plain = self.sa.hmac_and_decrypt(self.get_ike_header(packet))
        auth = ikev2.IKEv2_payload_IDi(plain)[ikev2.IKEv2_payload_AUTH]
        # the initiator signs its IKE_SA_INIT message, the responder nonce and
        # prf(SK_pi, IDi), RFC 7296 section 2.15
        idi = bytes([self.sa.id_type, 0, 0, 0]) + self.sa.i_id
        self.verify_vpp_digital_signature(
            auth,
            raw(self.sa.vpp_init_req)
            + self.sa.r_nonce
            + self.sa.calc_prf(self.sa.sk_pi, idi),
        )


class TestInitiatorDigitalSignatureProfile(TestInitiatorDigitalSignature):
    """A digital-signature profile signs with RSASSA-PSS"""

    vpp_sig_algid = PSS_SHA256_DER

    def config_tc(self):
        super().config_tc()
        self.p.add_auth(method="digital-signature", data=self.p.auth["data"])


class TestInitiatorPeerCA(PeerCA, TestInitiatorDigitalSignature):
    """The initiator verifies the certificate of the responder with a CA"""

    cert_dns = "vpp.home"


class TestInitiatorLocalCert(TestInitiatorDigitalSignature):
    """The initiator sends its certificate between IDi and IDr"""

    send_local_cert = True


class TestInitiatorDigitalSignatureNoNotify(TestInitiatorDigitalSignature):
    """An initiator rejects a method 14 answer from a responder that sent no notify."""

    def config_tc(self):
        super().config_tc()
        self.sa.sig_hashes = None

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def verify_sa_auth_req(self, packet):
        # without the notify from the responder the initiator uses method 1
        TemplateInitiator.verify_sa_auth_req(self, packet)
        plain = self.sa.hmac_and_decrypt(self.get_ike_header(packet))
        auth = ikev2.IKEv2_payload_IDi(plain)[ikev2.IKEv2_payload_AUTH]
        self.assertEqual(auth.auth_type, 1)

    def test_initiator(self):
        self.initiate_sa_init()
        self.sa.force_auth_method = 14
        self.sa.auth_data = self.sa.digital_signature(
            self.sa.generate_authmsg(raw(self.sa.init_resp_packet))
        )
        self.sa.calc_child_keys()
        self.send_auth_response()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        for sa in self.vapi.ikev2_sa_v2_dump():
            self.assertNotEqual(sa.sa.state, 4)  # AUTHENTICATED


class TestResponderDigitalSignatureRejected(TestResponderRsaSign):
    """Method 14 with a signature of another key is rejected; base of the
    cases the responder must answer with AUTHENTICATION_FAILED."""

    vpp_worker_count = 0
    sig_hashes = b"\x00\x02\x00\x03\x00\x04"

    def config_tc(self):
        super().config_tc()
        self.sa.sig_hashes = self.sig_hashes

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def authmsg(self):
        return self.sa.generate_authmsg(raw(self.sa.init_req_packet))

    def forge(self):
        """Replace the honest AUTH value built by the peer."""
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.sa.auth_data = self.sa.digital_signature(self.authmsg(), key=other)

    def verify_sa_auth_resp(self, packet):
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.exch_type, 35)  # IKE_AUTH
        self.assertIn("Response", ih.flags)
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(notify.type, 24)  # AUTHENTICATION_FAILED

    def test_responder(self):
        self.send_sa_init_req()
        self.forge()
        self.send_sa_auth()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestResponderDigitalSignatureSha1(TestResponderDigitalSignatureRejected):
    """Method 14 with a valid sha1WithRSAEncryption signature is rejected."""

    def forge(self):
        self.sa.auth_data = self.sa.digital_signature(self.authmsg(), SHA1_WITH_RSA)


class TestResponderDigitalSignatureShortId(TestResponderDigitalSignatureRejected):
    """Method 14 whose length octet covers the whole payload is rejected."""

    def forge(self):
        self.sa.auth_data = bytes([len(SHA256_WITH_RSA)]) + SHA256_WITH_RSA[:5]


class TestResponderDigitalSignatureOneOctet(TestResponderDigitalSignatureRejected):
    """Method 14 with nothing but the length octet is rejected."""

    def forge(self):
        self.sa.auth_data = bytes([len(SHA256_WITH_RSA)])


class TestResponderDigitalSignatureNoSignature(TestResponderDigitalSignatureRejected):
    """Method 14 with an AlgorithmIdentifier and no signature is rejected."""

    def forge(self):
        self.sa.auth_data = bytes([len(SHA256_WITH_RSA)]) + SHA256_WITH_RSA


class TestResponderDigitalSignatureBadLength(TestResponderDigitalSignatureRejected):
    """Method 14 whose length octet exceeds the payload is rejected."""

    def forge(self):
        self.sa.auth_data = b"\xff" + self.sa.auth_data[1:]


class TestResponderDigitalSignatureNoNotify(TestResponderDigitalSignatureRejected):
    """Method 14 without the SIGNATURE_HASH_ALGORITHMS exchange is rejected."""

    sig_hashes = None

    def forge(self):
        self.sa.force_auth_method = 14
        self.sa.auth_data = self.sa.digital_signature(self.authmsg())


class TestResponderDigitalSignatureProfile(TestResponderDigitalSignatureRejected):
    """A digital-signature profile does not accept method 1."""

    sig_hashes = None

    def config_tc(self):
        super().config_tc()
        self.p.add_auth(method="digital-signature", data=self.p.auth["data"])

    def forge(self):
        pass  # the honest peer signs with method 1: it saw no notify


class TestResponderRsaSignAfterNotify(TestResponderRsaSign):
    """An rsa-sig profile accepts method 1 after the notify exchange and
    answers with method 1, as older releases of the plugin expect."""

    vpp_worker_count = 0

    def config_tc(self):
        super().config_tc()
        self.sa.sig_hashes = b"\x00\x01\x00\x02\x00\x03\x00\x04"

    def verify_sa_init(self, packet):
        super().verify_sa_init(packet)
        self.assertIsNotNone(self.sa.peer_sig_hashes)
        # sign as a peer that announces the hashes and implements method 1 only
        self.sa.peer_sig_hashes = None
        self.sa.auth_init()

    def verify_sa_auth_resp(self, packet):
        super().verify_sa_auth_resp(packet)
        plain = self.sa.hmac_and_decrypt(self.get_ike_header(packet))
        auth = ikev2.IKEv2_payload_IDr(plain)[ikev2.IKEv2_payload_AUTH]
        self.assertEqual(auth.auth_type, 1)


class TestResponderSigHashesOddLength(TestResponderRsaSign):
    """A SIGNATURE_HASH_ALGORITHMS list of odd length is a malformed request."""

    vpp_worker_count = 0

    def config_tc(self):
        super().config_tc()
        self.sa.sig_hashes = b"\x00\x02\x00"

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_responder(self):
        with self.assertRaises(CaptureTimeoutError):
            self.send_sa_init_req()
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)


class TestResponderTruncatedPskAuth(TemplateResponder, Ikev2Params):
    """A shared-key AUTH payload shorter than the PRF output is rejected."""

    auth_len = 1

    def config_tc(self):
        self.config_params()

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def verify_sa_auth_resp(self, packet):
        ih = self.get_ike_header(packet)
        self.assertEqual(ih.exch_type, 35)  # IKE_AUTH
        self.assertIn("Response", ih.flags)
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(ih))
        self.assertEqual(notify.type, 24)  # AUTHENTICATION_FAILED

    def test_responder(self):
        self.send_sa_init_req()
        self.sa.auth_data = self.sa.auth_data[: self.auth_len]
        self.send_sa_auth()
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestResponderEmptyPskAuth(TestResponderTruncatedPskAuth):
    """A shared-key AUTH payload without data is rejected."""

    auth_len = 0


class TestResponderBadNonceSize(TemplateResponder, Ikev2Params):
    """An IKE_SA_INIT request with a nonce of a wrong size is dropped."""

    def config_tc(self):
        self.config_params()

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_responder(self):
        # RFC 7296, 3.9: a nonce is 16 to 256 octets long
        for size in (0, 15, 257):
            msg = ikev2.IKEv2(
                init_SPI=self.sa.ispi, flags="Initiator", exch_type="IKE_SA_INIT"
            ) / ikev2.IKEv2_payload_Nonce(load=bytes(size))
            packet = self.create_packet(
                self.pg0, msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
            )
            self.send_and_assert_no_replies(self.pg0, packet)
            self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)


class TestResponderShortAuthPayload(TemplateResponder, Ikev2Params):
    """An AUTH payload shorter than its own header is rejected."""

    def config_tc(self):
        self.config_params()

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_responder(self):
        self.send_sa_init_req()
        # A generic payload header only: no method, no reserved bytes, no data.
        plain = ikev2.IKEv2_payload_IDi(
            next_payload="AUTH", IDtype=self.sa.id_type, load=self.sa.i_id
        ) / Raw(b"\x00\x00\x00\x04")
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="IKE_AUTH",
        )
        packet = self.create_packet(
            self.pg0,
            self.encrypt_ike_msg(header, plain, "IDi"),
            self.sa.sport,
            self.sa.dport,
            self.sa.natt,
            self.ip6,
        )
        self.send_and_assert_no_replies(self.pg0, packet)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestResponderInitRetransmit(TemplateResponder, Ikev2Params):
    """Only a request with the same nonce is answered as a retransmission."""

    def config_tc(self):
        self.config_params()

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def send_init(self, nonce):
        msg = ikev2.IKEv2(
            init_SPI=self.sa.ispi, flags="Initiator", exch_type="IKE_SA_INIT"
        ) / ikev2.IKEv2_payload_Nonce(load=nonce)
        packet = self.create_packet(
            self.pg0, msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()

    def n_init_retransmit(self):
        return sum(s.sa.stats.n_init_sa_retransmit for s in self.vapi.ikev2_sa_dump())

    def test_responder(self):
        self.send_sa_init_req()
        self.assertEqual(self.n_init_retransmit(), 0)
        # no nonce, a prefix of the nonce, the nonce followed by more data
        for nonce in (b"", self.sa.i_nonce[:1], self.sa.i_nonce + b"\x00"):
            self.send_init(nonce)
            self.assertEqual(self.n_init_retransmit(), 0)
        self.send_init(self.sa.i_nonce)
        self.assertEqual(self.n_init_retransmit(), 1)


class TestResponderDigitalSignature(TestResponderRsaSign):
    """RFC 7427: after both ends announce hashes, both sign with method 14."""

    vpp_worker_count = 0

    def config_tc(self):
        super().config_tc()
        # SHA2-256, SHA2-384, SHA2-512
        self.sa.sig_hashes = b"\x00\x02\x00\x03\x00\x04"

    def verify_sa_init(self, packet):
        super().verify_sa_init(packet)
        # the responder answers the announcement and does not offer SHA-1
        self.assertIsNotNone(self.sa.peer_sig_hashes)
        ids = self.sa.peer_sig_hashes
        self.assertEqual(len(ids) % 2, 0)
        offered = {int.from_bytes(ids[i : i + 2], "big") for i in range(0, len(ids), 2)}
        self.assertIn(2, offered)
        self.assertNotIn(1, offered)

    def verify_sa_auth_resp(self, packet):
        super().verify_sa_auth_resp(packet)
        plain = self.sa.hmac_and_decrypt(self.get_ike_header(packet))
        auth = ikev2.IKEv2_payload_IDr(plain)[ikev2.IKEv2_payload_AUTH]
        # the responder signs its IKE_SA_INIT message, the initiator nonce and
        # prf(SK_pr, IDr), RFC 7296 section 2.15
        idr = bytes([self.sa.id_type, 0, 0, 0]) + self.sa.r_id
        self.verify_vpp_digital_signature(
            auth,
            raw(self.sa.init_resp_packet)
            + self.sa.i_nonce
            + self.sa.calc_prf(self.sa.sk_pr, idr),
        )


class TestResponderDigitalSignatureProfilePss(TestResponderDigitalSignature):
    """A digital-signature profile answers with RSASSA-PSS"""

    vpp_sig_algid = PSS_SHA256_DER

    def config_tc(self):
        super().config_tc()
        self.p.add_auth(method="digital-signature", data=self.p.auth["data"])


class TestResponderDigitalSignaturePss(TestResponderDigitalSignature):
    """Method 14 signed by the peer with RSASSA-PSS, RFC 7427 encoding."""

    sig_algid = PSS_SHA256

    def config_tc(self):
        super().config_tc()
        self.sa.sig_algid = self.sig_algid


class TestResponderDigitalSignaturePssDer(TestResponderDigitalSignaturePss):
    """Method 14 with the RSASSA-PSS identifier as a DER encoder writes it."""

    sig_algid = PSS_SHA256_DER


class TestResponderDigitalSignatureSha384(TestResponderDigitalSignaturePss):
    """Method 14 signed by the peer with sha384WithRSAEncryption."""

    sig_algid = SHA384_WITH_RSA


class TestResponderDigitalSignatureSha512(TestResponderDigitalSignaturePss):
    """Method 14 signed by the peer with sha512WithRSAEncryption."""

    sig_algid = SHA512_WITH_RSA


class TestResponderDigitalSignatureSha256Absent(TestResponderDigitalSignaturePss):
    """Method 14 with sha256WithRSAEncryption and no NULL parameters."""

    sig_algid = SHA256_WITH_RSA_ABSENT


class TestResponderDigitalSignatureSha384Absent(TestResponderDigitalSignaturePss):
    """Method 14 with sha384WithRSAEncryption and no NULL parameters."""

    sig_algid = SHA384_WITH_RSA_ABSENT


class TestResponderDigitalSignatureSha512Absent(TestResponderDigitalSignaturePss):
    """Method 14 with sha512WithRSAEncryption and no NULL parameters."""

    sig_algid = SHA512_WITH_RSA_ABSENT


class TestResponderInvalidNewChildModp(TestResponderPsk):
    """An invalid new Child KE preserves the existing Child and permits cleanup."""

    def test_responder(self):
        super().test_responder()
        plain, first_payload = self.generate_auth_payload(is_rekey=True, kex=True)
        plain[ikev2.IKEv2_payload_KE].load = bytes(len(self.sa.my_dh_pub_key))
        plain[ikev2.IKEv2_payload_TSr].next_payload = 0
        plain[ikev2.IKEv2_payload_TSr].remove_payload()
        self.assertFalse(plain.haslayer(ikev2.IKEv2_payload_Notify))
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="CREATE_CHILD_SA",
        )
        request = self.encrypt_ike_msg(header, plain, first_payload)
        packet = self.create_packet(self.pg0, request, self.sa.sport, self.sa.dport)
        reply = self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])
        notify = ikev2.IKEv2_payload_Notify(self.sa.hmac_and_decrypt(reply))
        self.assertEqual(notify.type, 17)
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        self.verify_ipsec_sas()


class TestResponderInvalidModp(TestResponderPsk):
    """An all-zero MODP public value must be rejected before IKE_AUTH."""

    invalid_ke_length = None
    append_ke_byte = False

    def tearDown(self):
        super(IkePeer, self).tearDown()
        self.p.remove_vpp_config()

    def test_responder(self):
        length = self.invalid_ke_length
        if length is None:
            length = len(self.sa.my_dh_pub_key)
        key = self.sa.my_dh_pub_key + b"\x00" if self.append_ke_byte else bytes(length)
        request = ikev2.IKEv2(
            init_SPI=self.sa.ispi, flags="Initiator", exch_type="IKE_SA_INIT"
        ) / self.generate_sa_init_payload(dh_pub_key=key)
        packet = self.create_packet(self.pg0, request, self.sa.sport, self.sa.dport)
        reply = self.get_ike_header(self.send_and_expect(self.pg0, packet, self.pg0)[0])
        self.assertEqual(reply.exch_type, 34)
        self.assertEqual(reply[ikev2.IKEv2_payload_Notify].type, 17)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)


class TestInitiatorShortEcp384(TestInitiatorInvalidModp):
    """A one-byte ECP-384 response must not cause an IKE_AUTH request."""

    invalid_ke_length = 1

    def config_tc(self):
        TestInitiatorEcp384.config_tc(self)


class TestResponderShortEcp256(TestResponderInvalidModp):
    """A one-byte ECP-256 request must not install IKE or Child SAs."""

    invalid_ke_length = 1

    def config_tc(self):
        TestAES_GCM_16_256_ECP256_ESP_AES_GCM_16.config_tc(self)


class TestInitiatorInvalidEcp384(TestInitiatorShortEcp384):
    """An off-curve ECP-384 response must not cause an IKE_AUTH request."""

    invalid_ke_length = None


class TestResponderInvalidEcp256(TestResponderShortEcp256):
    """An off-curve ECP-256 request must not install IKE or Child SAs."""

    invalid_ke_length = None


class TestResponderMalformedProposal(TestResponderPsk):
    """A Proposal length that disagrees with its content must be rejected."""

    def verify_counters(self):
        # The rejected requests also count as received IKE_SA_INIT requests.
        pass

    def test_responder(self):
        # (more proposals follow, proposal length) around the 8-octet Proposal
        for more, length in ((2, 0), (0, 0), (2, 7), (0, 7), (2, 9), (0, 9)):
            proposal = bytes([more, 0]) + length.to_bytes(2, "big") + b"\x01\x01\0\0"
            payload = bytes([0, 0]) + (4 + len(proposal)).to_bytes(2, "big") + proposal
            header = ikev2.IKEv2(
                init_SPI=os.urandom(8),
                flags="Initiator",
                exch_type="IKE_SA_INIT",
                next_payload="SA",
                length=28 + len(payload),
            )
            self.pg0.add_stream(
                self.create_packet(self.pg0, raw(header) + payload, 500, 500)
            )
            self.pg0.enable_capture()
            self.pg_start()
            self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        super().test_responder()


class TestInitiatorLongEcp384(TestInitiatorShortEcp384):
    """An ECP-384 response with a trailing byte must be rejected."""

    append_ke_byte = True


class TestResponderLongEcp256(TestResponderShortEcp256):
    """An ECP-256 request with a trailing byte must be rejected."""

    append_ke_byte = True


class TestInitiatorResponseCache(TestInitiatorPsk):
    """Local requests must not replace the cached response to a peer request."""

    def test_initiator(self):
        super().test_initiator()
        request = self.create_empty_request()
        invalid = request.copy()
        encrypted = bytes(invalid[UDP].payload)
        invalid[UDP].remove_payload()
        invalid /= Raw(encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
        self.send_and_assert_no_replies(self.pg0, invalid)
        self.pg0.add_stream(request)
        self.pg0.enable_capture()
        self.pg_start()
        response = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(response.exch_type, 37)
        ispi = int.from_bytes(self.sa.child_sas[0].ispi, "little")
        self.pg0.enable_capture()
        self.vapi.ikev2_initiate_rekey_child_sa(ispi=ispi)
        self.pg0.get_capture(1)
        self.pg0.add_stream(request)
        self.pg0.enable_capture()
        self.pg_start()
        replay = self.get_ike_header(self.pg0.get_capture(1)[0])
        self.assertEqual(bytes(replay), bytes(response))


class TestMalformedMessages(TemplateResponder, Ikev2Params):
    """malformed packet test"""

    def tearDown(self):
        pass

    def config_tc(self):
        self.config_params()

    def create_ike_init_msg(self, length=None, payload=None):
        msg = ikev2.IKEv2(
            length=length,
            init_SPI="\x11" * 8,
            flags="Initiator",
            exch_type="IKE_SA_INIT",
        )
        if payload is not None:
            msg /= payload
        return self.create_packet(self.pg0, msg, self.sa.sport, self.sa.dport)

    def verify_bad_packet_length(self):
        ike_msg = self.create_ike_init_msg(length=0xDEAD)
        self.send_and_assert_no_replies(self.pg0, ike_msg * self.pkt_count)
        self.assert_counter(self.pkt_count, "bad_length")

    def verify_bad_sa_payload_length(self):
        p = ikev2.IKEv2_payload_SA(length=0xDEAD)
        ike_msg = self.create_ike_init_msg(payload=p)
        self.send_and_assert_no_replies(self.pg0, ike_msg * self.pkt_count)
        self.assert_counter(self.pkt_count, "malformed_packet")

    def test_responder(self):
        self.pkt_count = 254
        self.verify_bad_packet_length()
        self.verify_bad_sa_payload_length()


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestInitiatorResponderOneInstance(VppTestCase):
    """test ikev2 - initiator and responder of an IKE SA in one instance"""

    @classmethod
    def setUpClass(cls):
        super(TestInitiatorResponderOneInstance, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestInitiatorResponderOneInstance, cls).tearDownClass()

    def setUp(self):
        super(TestInitiatorResponderOneInstance, self).setUp()
        # the sites A and B are the VRFs 10 and 20, the ends of the pipe pipe0
        # are the wire between them, in the VRFs 30 and 40
        # the interfaces stay in the tables, which go with the instance
        for t in (10, 20, 30, 40):
            VppIpTable(self, t, register=False).add_vpp_config()
        self.create_loopback_interfaces(2)
        for lo, table, addr in zip(
            self.lo_interfaces, (10, 20), ("10.1.0.1", "10.2.0.1")
        ):
            lo.set_table_ip4(table)
            lo.admin_up()
            self.vapi.cli("set interface ip address %s %s/24" % (lo.name, addr))
        for cmd in (
            "pipe create",
            "set interface state pipe0 up",
            "set interface state pipe0.0 up",
            "set interface state pipe0.1 up",
            "set interface ip table pipe0.0 30",
            "set interface ip table pipe0.1 40",
            "set interface ip address pipe0.0 192.168.0.1/24",
            "set interface ip address pipe0.1 192.168.0.2/24",
        ):
            self.vapi.cli(cmd)
        sites = (
            ("a", "b", "192.168.0.1", "192.168.0.2", 30, 10, "10.1.0.0", "10.2.0.0"),
            ("b", "a", "192.168.0.2", "192.168.0.1", 40, 20, "10.2.0.0", "10.1.0.0"),
        )
        self.tunnels = []
        for i, (me, peer, src, dst, outer, inner, lan, rlan) in enumerate(sites):
            tun = VppIpIpTunInterface(
                self, self.lo_interfaces[i], src, dst, table_id=outer
            )
            tun.add_vpp_config()
            tun.set_table_ip4(inner)
            tun.admin_up()
            tun.set_unnumbered(self.lo_interfaces[i].sw_if_index)
            self.tunnels.append(tun)
            name = "to_%s" % peer
            for cmd in (
                "ikev2 profile add %s" % name,
                "ikev2 profile set %s auth shared-key-mic string test-only-key" % name,
                "ikev2 profile set %s id local fqdn %s.example.com" % (name, me),
                "ikev2 profile set %s id remote fqdn %s.example.com" % (name, peer),
                "ikev2 profile set %s traffic-selector local ip-range %s - %s.255 "
                "port-range 0 - 65535 protocol 0" % (name, lan, lan[:-2]),
                "ikev2 profile set %s traffic-selector remote ip-range %s - %s.255 "
                "port-range 0 - 65535 protocol 0" % (name, rlan, rlan[:-2]),
                "ikev2 profile set %s tunnel %s" % (name, tun.name),
                "ip route add %s/24 table %u via %s" % (rlan, inner, tun.name),
            ):
                self.vapi.cli(cmd)
        for cmd in (
            "ikev2 profile set to_b responder pipe0.0 192.168.0.2",
            "ikev2 profile set to_b ike-crypto-alg aes-gcm-16 256 ike-dh modp-2048",
            "ikev2 profile set to_b esp-crypto-alg aes-gcm-16 256",
        ):
            self.vapi.cli(cmd)

    def tearDown(self):
        for p in ("to_b", "to_a"):
            self.vapi.cli("ikev2 profile del %s" % p)
        super(TestInitiatorResponderOneInstance, self).tearDown()

    def authenticated_sas(self):
        state = VppEnum.vl_api_ikev2_state_t.AUTHENTICATED
        return [d.sa for d in self.vapi.ikev2_sa_v3_dump() if d.sa.state == state]

    def test_one_instance(self):
        """both ends of an IKE SA, the SPIs of the two are the same"""
        self.vapi.cli("ikev2 initiate sa-init to_b")
        # the exchanges run in the main loop, each API call lets it run
        for _ in range(100):
            if len(self.authenticated_sas()) == 2:
                break
            self.sleep(0.05)
        sas = self.authenticated_sas()
        self.assertEqual(len(sas), 2)
        self.assertEqual({sa.profile_name for sa in sas}, {"to_a", "to_b"})
        self.assertEqual(sas[0].ispi, sas[1].ispi)
        self.assertEqual(sas[0].rspi, sas[1].rspi)
        self.assertEqual(len(self.vapi.ipsec_sa_v5_dump()), 4)

        out = self.vapi.cli("ping 10.2.0.1 source loop0 table-id 10 repeat 3")
        self.assertIn("3 sent, 3 received", out)
        # each of the four ESP SAs carries the 3 packets of one direction
        for i in range(4):
            self.assertIn("packets:3 ", self.vapi.cli("show ipsec sa %u" % i))


@unittest.skipIf(
    "ikev2" in config.excluded_plugins
    or "ipip" in config.excluded_plugins
    or "pipe" in config.excluded_plugins,
    "Exclude tests requiring IKEv2, IPIP and pipe plugins",
)
class TestIkev2PerVrf(VppTestCase):
    """test ikev2 - tenants in VRFs with the same addresses and IDs"""

    @classmethod
    def setUpClass(cls):
        super(TestIkev2PerVrf, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestIkev2PerVrf, cls).tearDownClass()

    def setUp(self):
        super(TestIkev2PerVrf, self).setUp()
        # each tenant has a pipe, whose ends are the initiator and the
        # responder in two VRFs, the tenants use the same addresses and IDs
        # and only the traffic selectors of their profiles differ
        self.tenants = (
            (0, 30, 40, "10.1.0.0", "10.2.0.0"),
            (1, 50, 60, "10.3.0.0", "10.4.0.0"),
        )
        for t in (30, 40, 50, 60):
            VppIpTable(self, t, register=False).add_vpp_config()
        for n, i_table, r_table, i_lan, r_lan in self.tenants:
            for cmd in (
                "pipe create",
                "set interface state pipe%u up" % n,
                "set interface state pipe%u.0 up" % n,
                "set interface state pipe%u.1 up" % n,
                "set interface ip table pipe%u.0 %u" % (n, i_table),
                "set interface ip table pipe%u.1 %u" % (n, r_table),
                "set interface ip address pipe%u.0 192.168.0.1/24" % n,
                "set interface ip address pipe%u.1 192.168.0.2/24" % n,
            ):
                self.vapi.cli(cmd)
            for name, me, peer, lan, rlan in (
                ("init%u" % n, "a", "b", i_lan, r_lan),
                ("resp%u" % n, "b", "a", r_lan, i_lan),
            ):
                for cmd in (
                    "ikev2 profile add %s" % name,
                    "ikev2 profile set %s auth shared-key-mic string test-only-key"
                    % name,
                    "ikev2 profile set %s id local fqdn %s.example.com" % (name, me),
                    "ikev2 profile set %s id remote fqdn %s.example.com" % (name, peer),
                    "ikev2 profile set %s traffic-selector local ip-range %s - "
                    "%s.255 port-range 0 - 65535 protocol 0" % (name, lan, lan[:-2]),
                    "ikev2 profile set %s traffic-selector remote ip-range %s - "
                    "%s.255 port-range 0 - 65535 protocol 0" % (name, rlan, rlan[:-2]),
                ):
                    self.vapi.cli(cmd)
            for cmd in (
                "ikev2 profile set init%u responder pipe%u.0 192.168.0.2" % (n, n),
                "ikev2 profile set init%u ike-crypto-alg aes-gcm-16 256 "
                "ike-dh modp-2048" % n,
                "ikev2 profile set init%u esp-crypto-alg aes-gcm-16 256" % n,
            ):
                self.vapi.cli(cmd)
        self.vapi.cli("ikev2 profile set resp0 table-id 40")
        self.vapi.cli("ikev2 profile set resp1 table-id 60")

    def tearDown(self):
        for n, _, _, _, _ in self.tenants:
            for p in ("init%u" % n, "resp%u" % n):
                self.vapi.cli("ikev2 profile del %s" % p)
        super(TestIkev2PerVrf, self).tearDown()

    def authenticated_sas(self):
        state = VppEnum.vl_api_ikev2_state_t.AUTHENTICATED
        return [d.sa for d in self.vapi.ikev2_sa_v3_dump() if d.sa.state == state]

    def test_per_vrf(self):
        """the responder takes the profile of the table of the peer"""
        self.assertIn("table-id 40", self.vapi.cli("show ikev2 profile"))
        self.vapi.cli("ikev2 initiate sa-init init0")
        self.vapi.cli("ikev2 initiate sa-init init1")
        # the exchanges run in the main loop, each API call lets it run
        for _ in range(100):
            if len(self.authenticated_sas()) == 4:
                break
            self.sleep(0.05)
        sas = self.authenticated_sas()
        self.assertEqual(
            sorted(sa.profile_name for sa in sas), ["init0", "init1", "resp0", "resp1"]
        )
        self.assertEqual(len(self.vapi.ipsec_sa_v5_dump()), 8)

        # the profiles have no tunnel, each end has a tunnel of its own in
        # the table of its peer
        tables = sorted(
            t.tunnel.table_id
            for t in self.vapi.ipip_tunnel_dump(sw_if_index=0xFFFFFFFF)
        )
        self.assertEqual(tables, [30, 40, 50, 60])


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestIkev2YamlConfig(VppYamlTestCase):
    """the ikev2 section and the ikev2 key of the interfaces in a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return """
interfaces:
  lo0:
    type: loopback
    state: up
    ip4: { address: 192.168.0.1/24 }
  ipsec0:
    type: ipsec
    unnumbered: lo0
    state: up
    ikev2: { profile: site_b }
router:
  vrfs:
    wire: { table-id: 7 }
ikev2:
  liveness-period: 10
  profiles:
    site_b:
      vrf: wire
      auth: { method: shared-key-mic, key: test-only-key }
      ppk: { id-type: opaque, id: 0xdeadbeef, secret: yaml-ppk-secret, mandatory: true }
      local-id: { type: fqdn, data: site-a.example.com }
      remote-id: { type: ip4-addr, data: 192.168.0.2 }
      local-ts: { start-addr: 10.1.0.0, end-addr: 10.1.0.255 }
      remote-ts: { start-addr: 10.2.0.0, end-addr: 10.2.0.255, protocol: 17 }
      responder: { interface: lo0, address: 192.168.0.2 }
      ike: { crypto-alg: aes-gcm-16, key-size: 256, dh: modp-2048 }
      esp: { crypto-alg: aes-cbc, key-size: 128, integ-alg: sha1-96 }
      lifetime: { seconds: 3600, jitter: 10, handover: 5 }
"""

    def test_yaml_config(self):
        """a profile with all its settings and the tunnel it protects"""
        out = self.vapi.cli("show ikev2 profile")
        for s in (
            "profile site_b",
            "auth-method shared-key-mic auth data test-only-key",
            "ppk id-type opaque id 0xdeadbeef (mandatory)",
            "local id-type fqdn data site-a.example.com",
            "remote id-type ip4-addr data 192.168.0.2",
            "local traffic-selector addr 10.1.0.0 - 10.1.0.255 port 0 - 65535 protocol 0",
            "remote traffic-selector addr 10.2.0.0 - 10.2.0.255 port 0 - 65535 protocol 17",
            "protected tunnel ipsec0",
            "responder lo0 192.168.0.2",
            "ike-crypto-alg aes-gcm-16 256 ike-integ-alg none ike-dh modp-2048",
            "esp-crypto-alg aes-cbc 128 esp-integ-alg sha1-96",
            "lifetime 3600 jitter 10 handover 5",
            "table-id 7",
        ):
            self.assertIn(s, out)


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestIkev2YamlConfigErrors(VppYamlBadConfigTestCase):
    """the errors of the ikev2 section of a YAML config"""

    def test_yaml_config_errors(self):
        """profile names, references to profiles and settings which do not fit"""
        tun = (
            "interfaces:\n"
            "  lo0: { type: loopback, ip4: { address: 192.168.0.1/24 } }\n"
            "  ipsec0:\n"
            "    type: ipsec\n"
            "    ikev2: { profile: %s }\n"
        )
        cases = [
            (
                "ikev2: { profiles: { site-b: {} } }\n",
                b"'site-b' is not a profile name, only letters, digits and '_'",
            ),
            (
                tun % "nosuch" + "ikev2: { profiles: { site_b: {} } }\n",
                b"protected by profile nosuch which does not exist",
            ),
            (
                "ikev2: { profiles: { site_b: { vrf: nosuch } } }\n",
                b"nosuch is not in router.vrfs",
            ),
            (
                "ikev2: { profiles: { site_b: { initiate: true } } }\n",
                b"responder is required to initiate",
            ),
            (
                "ikev2: { profiles: { site_b: { auth: { method: shared-key-mic } } } }\n",
                b"key or key-hex is required by the method",
            ),
            (
                "ikev2:\n  profiles:\n    site_b:\n"
                "      remote-id: { type: ip4-addr, data: 2001:db8::1 }\n",
                b"is not an address of the identity type",
            ),
            (
                "ikev2:\n  profiles:\n    site_b:\n" "      ppk: { id: ppk1 }\n",
                b"secret or secret-hex is required",
            ),
            (
                "ikev2:\n  profiles:\n    site_b:\n"
                "      ppk: { id: '', secret: s, mandatory: true }\n",
                b"PPK ID cannot be empty",
            ),
        ]
        for text, marker in cases:
            out = self.start_until(text, marker, plugins=("ikev2", "ipip"))
            self.assertIn(marker, out)


def find_notify_payload_in_chain(payload, notify_type):
    p = payload
    while p and not isinstance(p, NoPayload):
        if isinstance(p, ikev2.IKEv2_payload_Notify) and p.type == notify_type:
            return p
        p = p.payload
    return None


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestResponderPPK(TemplateResponder, Ikev2Params):
    """test ikev2 responder - RFC 8784 PPK (mandatory, fixed ID)"""

    vpp_worker_count = 2
    PPK_ID_TYPE = "fixed"
    PPK_ID = b"ppk-id-vpp-test-01"
    PPK_SECRET = b"0123456789abcdef0123456789abcdef"
    PPK_MANDATORY = True
    PEER_SEND_USE_PPK = True
    PEER_PPK_ID_TYPE = None
    PEER_PPK_ID = None
    PEER_PPK_SECRET = None
    PEER_SEND_NO_PPK_AUTH = False
    EXPECT_PPK_USED = True

    def config_tc(self):
        self.ppk_id_type_val = PPKIDType.value(
            self.PEER_PPK_ID_TYPE or self.PPK_ID_TYPE
        )
        self.peer_ppk_id = self.PPK_ID if self.PEER_PPK_ID is None else self.PEER_PPK_ID
        self.peer_ppk_secret = (
            self.PPK_SECRET if self.PEER_PPK_SECRET is None else self.PEER_PPK_SECRET
        )
        self.config_params(
            {
                "ppk": {
                    "ppk_id": self.PPK_ID,
                    "secret": self.PPK_SECRET,
                    "id_type": self.PPK_ID_TYPE,
                    "mandatory": self.PPK_MANDATORY,
                }
            }
        )

    def send_sa_init_req(self):
        self.sa.init_req_packet = ikev2.IKEv2(
            init_SPI=self.sa.ispi, flags="Initiator", exch_type="IKE_SA_INIT"
        ) / self.generate_sa_init_payload(next_payload="Notify")

        src_address = inet_pton(socket.AF_INET, self.pg0.remote_ip4)
        dst_address = inet_pton(socket.AF_INET, self.pg0.local_ip4)
        src_nat = self.sa.compute_nat_sha1(src_address, self.sa.sport)
        dst_nat = self.sa.compute_nat_sha1(dst_address, self.sa.dport)
        nat_src = ikev2.IKEv2_payload_Notify(
            type="NAT_DETECTION_SOURCE_IP", load=src_nat, next_payload="Notify"
        )
        if self.PEER_SEND_USE_PPK:
            nat_dst = ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_DESTINATION_IP",
                load=dst_nat,
                next_payload="Notify",
            )
            self.sa.init_req_packet = (
                self.sa.init_req_packet
                / nat_src
                / nat_dst
                / ikev2.IKEv2_payload_Notify(type=NOTIFY_USE_PPK)
            )
        else:
            nat_dst = ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_DESTINATION_IP", load=dst_nat
            )
            self.sa.init_req_packet = self.sa.init_req_packet / nat_src / nat_dst

        ike_msg = self.create_packet(
            self.pg0,
            self.sa.init_req_packet,
            self.sa.sport,
            self.sa.dport,
            self.sa.natt,
            self.ip6,
        )
        self.pg0.add_stream(ike_msg)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        self.verify_sa_init(capture[0])

    def verify_sa_init(self, packet):
        ih = self.get_ike_header(packet)
        self.sa.init_resp_packet = ih
        self.assertEqual(ih.id, self.sa.msg_id)
        self.assertEqual(ih.exch_type, 34)
        self.assertIn("Response", ih.flags)
        self.assertEqual(ih.init_SPI, self.sa.ispi)
        self.assertNotEqual(ih.resp_SPI, 0)
        self.sa.rspi = ih.resp_SPI
        self.sa.r_nonce = ih[ikev2.IKEv2_payload_Nonce].load
        self.sa.r_dh_data = ih[ikev2.IKEv2_payload_KE].load

        use_ppk = find_notify_payload_in_chain(ih, NOTIFY_USE_PPK)
        if self.PEER_SEND_USE_PPK:
            self.assertIsNotNone(use_ppk)
            self.assertEqual(use_ppk.load, b"")
        else:
            self.assertIsNone(use_ppk)

        self.sa.complete_dh_data()
        self.sa.calc_keys()
        if self.PEER_SEND_USE_PPK:
            self.sa.apply_ppk_keys(self.peer_ppk_secret)
        self.sa.auth_init()

    def build_auth_plain(self):
        plain, first_payload = self.generate_auth_payload(last_payload="Notify")
        if self.PEER_SEND_USE_PPK:
            ppk_data = bytes([self.ppk_id_type_val]) + self.peer_ppk_id
            if self.PEER_SEND_NO_PPK_AUTH:
                no_ppk_auth = self.sa.calc_auth(
                    self.sa.init_req_packet,
                    is_responder=False,
                    key=self.sa.sk_pi_no_ppk,
                )
                plain = (
                    plain
                    / ikev2.IKEv2_payload_Notify(
                        type="INITIAL_CONTACT", next_payload="Notify"
                    )
                    / ikev2.IKEv2_payload_Notify(
                        type=NOTIFY_PPK_IDENTITY,
                        load=ppk_data,
                        next_payload="Notify",
                    )
                    / ikev2.IKEv2_payload_Notify(
                        type=NOTIFY_NO_PPK_AUTH, load=no_ppk_auth
                    )
                )
            else:
                plain = (
                    plain
                    / ikev2.IKEv2_payload_Notify(
                        type="INITIAL_CONTACT", next_payload="Notify"
                    )
                    / ikev2.IKEv2_payload_Notify(
                        type=NOTIFY_PPK_IDENTITY, load=ppk_data
                    )
                )
        else:
            plain = plain / ikev2.IKEv2_payload_Notify(type="INITIAL_CONTACT")
        return plain, first_payload

    def send_sa_auth(self):
        plain, first_payload = self.build_auth_plain()
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="IKE_AUTH",
        )
        ike_msg = self.encrypt_ike_msg(header, plain, first_payload)
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        self.verify_sa_auth_resp(capture[0])

    def verify_sa_auth_resp(self, packet):
        ike = self.get_ike_header(packet)
        self.verify_udp(packet[UDP])
        self.assertEqual(ike.id, self.sa.msg_id)
        plain = self.sa.hmac_and_decrypt(ike)
        idr = ikev2.IKEv2_payload_IDr(plain)
        ppk_n = find_notify_payload_in_chain(idr, NOTIFY_PPK_IDENTITY)
        if self.EXPECT_PPK_USED:
            self.assertIsNotNone(ppk_n)
            self.assertEqual(ppk_n.load, b"")
        else:
            self.assertIsNone(ppk_n)
            if hasattr(self.sa, "sk_d_no_ppk"):
                self.sa.sk_d = self.sa.sk_d_no_ppk
                self.sa.sk_pi = self.sa.sk_pi_no_ppk
                self.sa.sk_pr = self.sa.sk_pr_no_ppk
        expected_r_auth = self.sa.calc_auth(
            self.sa.init_resp_packet, is_responder=True, key=self.sa.sk_pr
        )
        self.assertEqual(idr[ikev2.IKEv2_payload_AUTH].load, expected_r_auth)
        prop = idr[ikev2.IKEv2_payload_Proposal]
        self.assertEqual(prop.SPIsize, 4)
        self.sa.child_sas[0].rspi = prop.SPI
        self.sa.calc_child_keys()

    def test_responder(self):
        super(TestResponderPPK, self).test_responder()
        out = self.vapi.cli("show ikev2 sa details")
        if self.EXPECT_PPK_USED:
            self.assertIn(f"PPK: used (id-type {self.PPK_ID_TYPE})", out)
        else:
            self.assertNotIn("PPK: used", out)


class TestResponderPPKOpaqueAndRekey(TestResponderPPK):
    """test ikev2 responder - RFC 8784 PPK opaque binary ID + IKE SA rekey"""

    PPK_ID_TYPE = "opaque"
    PPK_ID = b"\x01\xde\xad\xbe\xef\x00\x42"

    def test_responder(self):
        super(TestResponderPPKOpaqueAndRekey, self).test_responder()
        newsa = self.sa.clone(self, spi=os.urandom(8))
        newsa.generate_dh_data()
        packet = self.create_sa_rekey_request(
            spi=newsa.ispi,
            dh_pub_key=newsa.my_dh_pub_key,
            nonce=newsa.i_nonce,
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)

        ih = self.get_ike_header(capture[0])
        plain = self.sa.hmac_and_decrypt(ih)
        sa = ikev2.IKEv2_payload_SA(plain)
        prop = sa[ikev2.IKEv2_payload_Proposal]
        newsa.rspi = prop.SPI
        newsa.r_nonce = sa[ikev2.IKEv2_payload_Nonce].load
        newsa.r_dh_data = sa[ikev2.IKEv2_payload_KE].load
        newsa.complete_dh_data()
        # RFC 8784 §3: rekey MUST NOT re-apply PPK; inherits from old sk_d
        newsa.calc_keys(sk_d=self.sa.sk_d)
        newsa.child_sas = self.sa.child_sas
        self.sa.child_sas = []
        self.verify_ike_sas(is_rekey=True)
        self.initiate_del_sa_from_initiator()
        self.sa = newsa
        self.verify_ike_sas()
        out = self.vapi.cli("show ikev2 sa details")
        self.assertIn("PPK: used (id-type opaque)", out)


class TestResponderPPKOptionalFallback(TestResponderPPK):
    """test ikev2 responder - optional PPK fallback via NO_PPK_AUTH"""

    PPK_MANDATORY = False
    PEER_PPK_ID = b"unknown-ppk-id"
    PEER_SEND_NO_PPK_AUTH = True
    EXPECT_PPK_USED = False


class TestResponderPPKAuthFailures(TestResponderPPK):
    """test ikev2 responder - RFC 8784 mandatory / no-downgrade failures"""

    def tearDown(self):
        VppTestCase.tearDown(self)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.p.remove_vpp_config()
        self.assertIsNone(self.p.query_vpp_config())

    def _expect_auth_failed_on_ike_auth(self):
        self.send_sa_init_req()
        plain, first_payload = self.build_auth_plain()
        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.new_msg_id(),
            flags="Initiator",
            exch_type="IKE_AUTH",
        )
        ike_msg = self.encrypt_ike_msg(header, plain, first_payload)
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg0.add_stream(packet)
        self.pg0.enable_capture()
        self.pg_start()
        capture = self.pg0.get_capture(1)
        ih = self.get_ike_header(capture[0])
        plain_resp = self.sa.hmac_and_decrypt(ih)
        n = ikev2.IKEv2_payload_Notify(plain_resp)
        self.assertEqual(n.type, NOTIFY_AUTHENTICATION_FAILED)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)

    def test_responder(self):
        # Case 1: Mandatory PPK profile rejects peer that omits USE_PPK
        self.PEER_SEND_USE_PPK = False
        self._expect_auth_failed_on_ike_auth()

        # Case 2: Matching PPK_ID with wrong PPK secret MUST NOT downgrade to NO_PPK_AUTH
        self.sa = self.sa.clone(self, spi=os.urandom(8))
        self.sa.generate_dh_data()
        self.PEER_SEND_USE_PPK = True
        self.PEER_SEND_NO_PPK_AUTH = True
        self.peer_ppk_id = self.PPK_ID
        self.peer_ppk_secret = b"wrong-ppk-secret-must-fail-00000"
        self._expect_auth_failed_on_ike_auth()


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestInitiatorPPK(TemplateInitiator, Ikev2Params):
    """test ikev2 initiator - RFC 8784 PPK (mandatory, fixed ID)"""

    vpp_worker_count = 2
    PPK_ID_TYPE = "fixed"
    PPK_ID = b"ppk-init-vpp-01"
    PPK_SECRET = b"fedcba9876543210fedcba9876543210"
    PPK_MANDATORY = True
    RESPONDER_SEND_USE_PPK = True
    RESPONDER_ACCEPT_PPK = True
    RESPONDER_PPK_IDENTITY_DATA = b""

    def config_tc(self):
        self.ppk_id_type_val = PPKIDType.value(self.PPK_ID_TYPE)
        self.config_params(
            {
                "is_initiator": False,  # VPP is initiator, scapy is responder
                "ike-crypto": ("AES-GCM-16ICV", 32),
                "ike-integ": "NULL",
                "ike-dh": "3072MODPgr",
                "ike_transforms": {
                    "crypto_alg": 20,  # aes-gcm-16
                    "crypto_key_size": 256,
                    "dh_group": 15,  # modp-3072
                },
                "esp_transforms": {
                    "crypto_alg": 12,  # aes-cbc
                    "crypto_key_size": 256,
                    "integ_alg": 12,  # hmac-sha2-256-128
                },
                "responder": {
                    "sw_if_index": self.pg0.sw_if_index,
                    "addr": self.pg0.remote_ip4,
                },
                "ppk": {
                    "ppk_id": self.PPK_ID,
                    "secret": self.PPK_SECRET,
                    "id_type": self.PPK_ID_TYPE,
                    "mandatory": self.PPK_MANDATORY,
                },
            }
        )

    def verify_sa_init_request(self, packet):
        super(TestInitiatorPPK, self).verify_sa_init_request(packet)
        use_ppk = find_notify_payload_in_chain(packet[ikev2.IKEv2], NOTIFY_USE_PPK)
        self.assertIsNotNone(use_ppk)
        self.assertEqual(use_ppk.load, b"")
        if self.RESPONDER_SEND_USE_PPK:
            self.sa.apply_ppk_keys(self.PPK_SECRET)

    def send_init_response(self):
        tr_attr = self.sa.ike_crypto_attr()
        trans = (
            ikev2.IKEv2_payload_Transform(
                transform_type="Encryption",
                transform_id=self.sa.ike_crypto,
                length=tr_attr[1],
                key_length=tr_attr[0],
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="Integrity", transform_id=self.sa.ike_integ
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="PRF", transform_id=self.sa.ike_prf_alg.name
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="GroupDesc", transform_id=self.sa.ike_dh
            )
        )
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1, proto="IKEv2", trans_nb=4, trans=trans
        )
        src_address = inet_pton(socket.AF_INET, self.pg0.remote_ip4)
        dst_address = inet_pton(socket.AF_INET, self.pg0.local_ip4)
        src_nat = self.sa.compute_nat_sha1(src_address, self.sa.sport)
        dst_nat = self.sa.compute_nat_sha1(dst_address, self.sa.dport)

        self.sa.init_resp_packet = (
            ikev2.IKEv2(
                init_SPI=self.sa.ispi,
                resp_SPI=self.sa.rspi,
                exch_type="IKE_SA_INIT",
                flags="Response",
            )
            / ikev2.IKEv2_payload_SA(next_payload="KE", prop=props)
            / ikev2.IKEv2_payload_KE(
                next_payload="Nonce",
                group=self.sa.ike_dh,
                load=self.sa.my_dh_pub_key,
            )
            / ikev2.IKEv2_payload_Nonce(load=self.sa.r_nonce, next_payload="Notify")
            / ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_SOURCE_IP", load=src_nat, next_payload="Notify"
            )
        )
        if self.RESPONDER_SEND_USE_PPK:
            self.sa.init_resp_packet = (
                self.sa.init_resp_packet
                / ikev2.IKEv2_payload_Notify(
                    type="NAT_DETECTION_DESTINATION_IP",
                    load=dst_nat,
                    next_payload="Notify",
                )
                / ikev2.IKEv2_payload_Notify(type=NOTIFY_USE_PPK)
            )
        else:
            self.sa.init_resp_packet = (
                self.sa.init_resp_packet
                / ikev2.IKEv2_payload_Notify(
                    type="NAT_DETECTION_DESTINATION_IP", load=dst_nat
                )
            )

        ike_msg = self.create_packet(
            self.pg0,
            self.sa.init_resp_packet,
            self.sa.sport,
            self.sa.dport,
            False,
            self.ip6,
        )
        self.pg_send(self.pg0, ike_msg)
        capture = self.pg0.get_capture(1)
        self.verify_sa_auth_req(capture[0])

    def verify_sa_auth_req(self, packet):
        super(TestInitiatorPPK, self).verify_sa_auth_req(packet)
        ih = self.get_ike_header(packet)
        plain = self.sa.hmac_and_decrypt(ih)
        idi = ikev2.IKEv2_payload_IDi(plain)

        ppk_n = find_notify_payload_in_chain(idi, NOTIFY_PPK_IDENTITY)
        no_ppk_n = find_notify_payload_in_chain(idi, NOTIFY_NO_PPK_AUTH)
        if self.RESPONDER_SEND_USE_PPK:
            self.assertIsNotNone(ppk_n)
            self.assertEqual(ppk_n.load, bytes([self.ppk_id_type_val]) + self.PPK_ID)
            expected_i_auth = self.sa.calc_auth(
                self.sa.init_req_packet, is_responder=False, key=self.sa.sk_pi
            )
            self.assertEqual(idi[ikev2.IKEv2_payload_AUTH].load, expected_i_auth)
            if self.PPK_MANDATORY:
                self.assertIsNone(no_ppk_n)
            else:
                self.assertIsNotNone(no_ppk_n)
                expected_no_ppk = self.sa.calc_auth(
                    self.sa.init_req_packet,
                    is_responder=False,
                    key=self.sa.sk_pi_no_ppk,
                )
                self.assertEqual(no_ppk_n.load, expected_no_ppk)
        else:
            self.assertIsNone(ppk_n)
            self.assertIsNone(no_ppk_n)

    def send_auth_response(self):
        if self.RESPONDER_SEND_USE_PPK and not self.RESPONDER_ACCEPT_PPK:
            self.sa.sk_d = self.sa.sk_d_no_ppk
            self.sa.sk_pi = self.sa.sk_pi_no_ppk
            self.sa.sk_pr = self.sa.sk_pr_no_ppk
        self.sa.auth_init()
        self.sa.calc_child_keys()

        tr_attr = self.sa.esp_crypto_attr()
        trans = (
            ikev2.IKEv2_payload_Transform(
                transform_type="Encryption",
                transform_id=self.sa.esp_crypto,
                length=tr_attr[1],
                key_length=tr_attr[0],
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="Integrity", transform_id=self.sa.esp_integ
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="Extended Sequence Number", transform_id="No ESN"
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="Extended Sequence Number", transform_id="ESN"
            )
        )
        c = self.sa.child_sas[0]
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1, proto="ESP", SPIsize=4, SPI=c.rspi, trans_nb=4, trans=trans
        )
        tsi, tsr = self.sa.generate_ts(self.p.ts_is_ip4)
        plain = (
            ikev2.IKEv2_payload_IDi(
                next_payload="IDr", IDtype=self.sa.id_type, load=self.sa.i_id
            )
            / ikev2.IKEv2_payload_IDr(
                next_payload="AUTH", IDtype=self.sa.id_type, load=self.sa.r_id
            )
            / ikev2.IKEv2_payload_AUTH(
                next_payload="SA",
                auth_type=AuthMethod.value(self.sa.auth_method),
                load=self.sa.auth_data,
            )
            / ikev2.IKEv2_payload_SA(next_payload="TSi", prop=props)
            / ikev2.IKEv2_payload_TSi(
                next_payload="TSr", number_of_TSs=len(tsi), traffic_selector=tsi
            )
            / ikev2.IKEv2_payload_TSr(
                next_payload="Notify", number_of_TSs=len(tsr), traffic_selector=tsr
            )
        )
        if self.RESPONDER_SEND_USE_PPK and self.RESPONDER_ACCEPT_PPK:
            plain = (
                plain
                / ikev2.IKEv2_payload_Notify(
                    type="INITIAL_CONTACT", next_payload="Notify"
                )
                / ikev2.IKEv2_payload_Notify(
                    type=NOTIFY_PPK_IDENTITY, load=self.RESPONDER_PPK_IDENTITY_DATA
                )
            )
        else:
            plain = plain / ikev2.IKEv2_payload_Notify(type="INITIAL_CONTACT")

        header = ikev2.IKEv2(
            init_SPI=self.sa.ispi,
            resp_SPI=self.sa.rspi,
            id=self.sa.msg_id,
            flags="Response",
            exch_type="IKE_AUTH",
        )
        ike_msg = self.encrypt_ike_msg(header, plain, "IDi")
        packet = self.create_packet(
            self.pg0, ike_msg, self.sa.sport, self.sa.dport, self.sa.natt, self.ip6
        )
        self.pg_send(self.pg0, packet)

    def test_initiator(self):
        self.initiate_sa_init()
        self.send_auth_response()
        self.verify_ike_sas()
        self.verify_ike_sas_v2()
        out = self.vapi.cli("show ikev2 sa details")
        if self.RESPONDER_SEND_USE_PPK and self.RESPONDER_ACCEPT_PPK:
            self.assertIn(f"PPK: used (id-type {self.PPK_ID_TYPE})", out)
        else:
            self.assertNotIn("PPK: used", out)


class TestInitiatorPPKIgnoreNotifyData(TestInitiatorPPK):
    """test ikev2 initiator - RFC 8784 §3 ignores non-empty PPK_IDENTITY data from responder"""

    RESPONDER_PPK_IDENTITY_DATA = b"\x02ignored-data"


class TestInitiatorPPKOptionalFallback(TestInitiatorPPK):
    """test ikev2 initiator - optional PPK fallback when responder omits PPK_IDENTITY"""

    PPK_MANDATORY = False
    RESPONDER_SEND_USE_PPK = True
    RESPONDER_ACCEPT_PPK = False


class TestInitiatorPPKMandatoryAbortNoUsePPK(TestInitiatorPPK):
    """test ikev2 initiator - mandatory PPK aborts if responder omits USE_PPK"""

    PPK_MANDATORY = True
    RESPONDER_SEND_USE_PPK = False

    def tearDown(self):
        VppTestCase.tearDown(self)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        self.p.remove_vpp_config()
        self.assertIsNone(self.p.query_vpp_config())

    def test_initiator(self):
        self.pg0.enable_capture()
        self.pg_start()
        self.vapi.ikev2_initiate_sa_init(name=self.p.profile_name)
        capture = self.pg0.get_capture(1)
        self.verify_sa_init_request(capture[0])

        tr_attr = self.sa.ike_crypto_attr()
        trans = (
            ikev2.IKEv2_payload_Transform(
                transform_type="Encryption",
                transform_id=self.sa.ike_crypto,
                length=tr_attr[1],
                key_length=tr_attr[0],
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="Integrity", transform_id=self.sa.ike_integ
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="PRF", transform_id=self.sa.ike_prf_alg.name
            )
            / ikev2.IKEv2_payload_Transform(
                transform_type="GroupDesc", transform_id=self.sa.ike_dh
            )
        )
        props = ikev2.IKEv2_payload_Proposal(
            proposal=1, proto="IKEv2", trans_nb=4, trans=trans
        )
        src_nat = self.sa.compute_nat_sha1(
            inet_pton(socket.AF_INET, self.pg0.remote_ip4), self.sa.sport
        )
        dst_nat = self.sa.compute_nat_sha1(
            inet_pton(socket.AF_INET, self.pg0.local_ip4), self.sa.dport
        )
        resp = (
            ikev2.IKEv2(
                init_SPI=self.sa.ispi,
                resp_SPI=self.sa.rspi,
                exch_type="IKE_SA_INIT",
                flags="Response",
            )
            / ikev2.IKEv2_payload_SA(next_payload="KE", prop=props)
            / ikev2.IKEv2_payload_KE(
                next_payload="Nonce",
                group=self.sa.ike_dh,
                load=self.sa.my_dh_pub_key,
            )
            / ikev2.IKEv2_payload_Nonce(load=self.sa.r_nonce, next_payload="Notify")
            / ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_SOURCE_IP", load=src_nat, next_payload="Notify"
            )
            / ikev2.IKEv2_payload_Notify(
                type="NAT_DETECTION_DESTINATION_IP", load=dst_nat
            )
        )
        ike_msg = self.create_packet(
            self.pg0, resp, self.sa.sport, self.sa.dport, False, self.ip6
        )
        # VPP must abort cleanly without sending IKE_AUTH
        self.send_and_assert_no_replies(self.pg0, ike_msg)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)


class TestInitiatorPPKMandatoryAbortNoPPKId(TestInitiatorPPK):
    """test ikev2 initiator - mandatory PPK sends INFORMATIONAL(AUTH_FAILED) if responder omits PPK_IDENTITY"""

    PPK_MANDATORY = True
    RESPONDER_SEND_USE_PPK = True
    RESPONDER_ACCEPT_PPK = False

    def tearDown(self):
        VppTestCase.tearDown(self)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)
        self.assertEqual(len(self.vapi.ipsec_sa_dump()), 0)
        self.p.remove_vpp_config()
        self.assertIsNone(self.p.query_vpp_config())

    def test_initiator(self):
        self.initiate_sa_init()
        self.pg0.enable_capture()
        self.send_auth_response()
        capture = self.pg0.get_capture(1)
        ih = self.get_ike_header(capture[0])
        self.assertEqual(ih.exch_type, 37)  # INFORMATIONAL
        self.assertIn("Initiator", ih.flags)
        self.assertNotIn("Response", ih.flags)
        plain = self.sa.hmac_and_decrypt(ih)
        n = ikev2.IKEv2_payload_Notify(plain)
        self.assertEqual(n.type, NOTIFY_AUTHENTICATION_FAILED)
        self.assertEqual(len(self.vapi.ikev2_sa_dump()), 0)


@unittest.skipIf(
    "ikev2" in config.excluded_plugins or "ipip" in config.excluded_plugins,
    "Exclude tests requiring IKEv2 plugin and IPIP plugin",
)
class TestProfilePPKCli(VppTestCase):
    """test ikev2 profile PPK CLI and API validation"""

    def test_ppk_cli(self):
        self.vapi.cli("ikev2 profile add ppk_cli_test")
        self.vapi.cli(
            "ikev2 profile set ppk_cli_test ppk id-type opaque id 0xdeadbeef "
            "secret string supersecretppk mandatory"
        )
        out = self.vapi.cli("show ikev2 profile")
        self.assertIn("ppk id-type opaque id 0xdeadbeef (mandatory)", out)
        self.assertNotIn("supersecretppk", out)
        self.vapi.cli("ikev2 profile set ppk_cli_test ppk del")
        out = self.vapi.cli("show ikev2 profile")
        self.assertNotIn("ppk id-type", out)
        self.vapi.cli("ikev2 profile del ppk_cli_test")

    def test_ppk_api_validation(self):
        self.vapi.ikev2_profile_add_del(name="ppk_api_test", is_add=True)
        # id_len == 0 rejected
        with self.vapi.assert_negative_api_retval():
            self.vapi.ikev2_profile_set_ppk(
                name="ppk_api_test",
                is_set=1,
                mandatory=1,
                id_type=PPKIDType.value("fixed"),
                is_hex=0,
                id_len=0,
                id=b"\x00" * 256,
                secret_len=8,
                secret=b"12345678",
            )
        # id_len > 256 rejected
        with self.vapi.assert_negative_api_retval():
            self.vapi.ikev2_profile_set_ppk(
                name="ppk_api_test",
                is_set=1,
                mandatory=1,
                id_type=PPKIDType.value("fixed"),
                is_hex=0,
                id_len=257,
                id=b"a" * 256,
                secret_len=8,
                secret=b"12345678",
            )
        # invalid id_type rejected
        with self.vapi.assert_negative_api_retval():
            self.vapi.ikev2_profile_set_ppk(
                name="ppk_api_test",
                is_set=1,
                mandatory=1,
                id_type=99,
                is_hex=0,
                id_len=4,
                id=b"test".ljust(256, b"\x00"),
                secret_len=8,
                secret=b"12345678",
            )
        # id_len == 256 accepted
        rv = self.vapi.ikev2_profile_set_ppk(
            name="ppk_api_test",
            is_set=1,
            mandatory=1,
            id_type=PPKIDType.value("fixed"),
            is_hex=0,
            id_len=256,
            id=b"x" * 256,
            secret_len=8,
            secret=b"12345678",
        )
        self.assertEqual(rv.retval, 0)
        self.vapi.ikev2_profile_add_del(name="ppk_api_test", is_add=False)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
