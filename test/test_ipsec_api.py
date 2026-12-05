import unittest

from framework import VppTestCase
from asfframework import VppTestRunner
from template_ipsec import IPsecIPv4Params
from vpp_papi import VppEnum
from ipaddress import IPv4Address

from vpp_ipsec import VppIpsecSA
from vpp_yaml_testcase import VppYamlTestCase


class IpsecApiTestCase(VppTestCase):
    """IPSec API tests"""

    vpp_worker_count = 2

    @classmethod
    def setUpClass(cls):
        super(IpsecApiTestCase, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(IpsecApiTestCase, cls).tearDownClass()

    def setUp(self):
        super(IpsecApiTestCase, self).setUp()
        self.create_pg_interfaces([0])
        self.pg0.config_ip4()
        self.pg0.admin_up()

        self.vpp_esp_protocol = VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_ESP
        self.vpp_ah_protocol = VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_AH
        self.ipv4_params = IPsecIPv4Params()

    def tearDown(self):
        self.pg0.unconfig_ip4()
        self.pg0.admin_down()
        super(IpsecApiTestCase, self).tearDown()

    def __sa_dump(self, sa):
        sa_dumps = self.vapi.ipsec_sa_v5_dump()
        for dump in sa_dumps:
            if dump.entry.sad_id == sa.id:
                return dump
        self.fail("SA not found in VPP")

    def test_failed_protection_releases_sa(self):
        """Rejected protection must not retain temporary SA references."""
        missing = 0xDEADBEEF
        self.assertNotIn(
            missing, [entry.entry.sad_id for entry in self.vapi.ipsec_sa_v5_dump()]
        )
        for case in ("missing inbound", "missing outbound", "non-tunnel interface"):
            with self.subTest(case=case):
                params = self.ipv4_params
                sa = VppIpsecSA(
                    self,
                    params.scapy_tun_sa_id,
                    params.scapy_tun_spi,
                    params.auth_algo_vpp_id,
                    params.auth_key,
                    params.crypt_algo_vpp_id,
                    params.crypt_key,
                    self.vpp_esp_protocol,
                )
                sa.add_vpp_config()
                inbound = [sa.id, missing] if case == "missing inbound" else [sa.id]
                outbound = missing if case == "missing outbound" else sa.id
                with self.vapi.assert_negative_api_retval():
                    self.vapi.ipsec_tunnel_protect_update(
                        tunnel={
                            "sw_if_index": self.pg0.sw_if_index,
                            "sa_out": outbound,
                            "n_sa_in": len(inbound),
                            "sa_in": inbound,
                        }
                    )
                self.assertEqual(
                    len(
                        self.vapi.ipsec_tunnel_protect_dump(
                            sw_if_index=self.pg0.sw_if_index
                        )
                    ),
                    0,
                )
                sa.remove_vpp_config()
                self.assertFalse(sa.query_vpp_config())

    def test_sa_basic(self):
        """basic SA API tests"""
        sa = VppIpsecSA(
            self,
            self.ipv4_params.scapy_tun_sa_id,
            self.ipv4_params.scapy_tun_spi,
            self.ipv4_params.auth_algo_vpp_id,
            self.ipv4_params.auth_key,
            self.ipv4_params.crypt_algo_vpp_id,
            self.ipv4_params.crypt_key,
            VppEnum.vl_api_ipsec_proto_t.IPSEC_API_PROTO_ESP,
            flags=VppEnum.vl_api_ipsec_sad_flags_t.IPSEC_API_SAD_FLAG_USE_ANTI_REPLAY
            | VppEnum.vl_api_ipsec_sad_flags_t.IPSEC_API_SAD_FLAG_IS_INBOUND,
        )
        sa.add_vpp_config()

        # check general SA dump
        dump = self.__sa_dump(sa)
        self.assertEqual(dump.entry.sad_id, sa.id)
        self.assertEqual(dump.entry.spi, sa.spi)
        self.assertEqual(dump.entry.protocol, sa.proto)
        self.assertEqual(dump.entry.crypto_algorithm, sa.crypto_alg)
        self.assertEqual(
            dump.entry.crypto_key.data[: dump.entry.crypto_key.length], sa.crypto_key
        )
        self.assertEqual(dump.entry.integrity_algorithm, sa.integ_alg)
        self.assertEqual(
            dump.entry.integrity_key.data[: dump.entry.integrity_key.length],
            sa.integ_key,
        )
        self.assertEqual(dump.entry.flags, sa.flags)
        self.assertEqual(dump.entry.tunnel.instance, 0)
        self.assertEqual(dump.entry.tunnel.src, IPv4Address("0.0.0.0"))
        self.assertEqual(dump.entry.tunnel.dst, IPv4Address("0.0.0.0"))
        self.assertEqual(dump.entry.tunnel.sw_if_index, 0)
        self.assertEqual(dump.entry.tunnel.table_id, sa.table_id)
        self.assertEqual(dump.entry.tunnel.encap_decap_flags, sa.tun_flags)
        self.assertEqual(dump.entry.tunnel.mode, 0)
        self.assertEqual(dump.entry.tunnel.flags, 0)
        self.assertEqual(dump.entry.tunnel.dscp, 0)
        self.assertEqual(dump.entry.tunnel.hop_limit, 0)
        self.assertEqual(dump.entry.salt, 0)
        self.assertEqual(dump.entry.udp_src_port, 0)
        self.assertEqual(dump.entry.udp_dst_port, 0)
        self.assertEqual(dump.entry.anti_replay_window_size, 64)
        self.assertEqual(dump.sw_if_index, 0xFFFFFFFF)
        self.assertEqual(dump.seq_outbound, 0)
        self.assertEqual(dump.last_seq_inbound, 0)
        self.assertEqual(dump.replay_window, 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(dump.thread_index, 0xFFFF)
        self.assertEqual(dump.stat_index, 0)

        # check SA binding API
        self.vapi.ipsec_sad_bind(sa_id=sa.id, worker=1)
        dump = self.__sa_dump(sa)
        self.assertEqual(dump.thread_index, 2)

        sa.remove_vpp_config()


class TestIpsecYamlConfig(VppYamlTestCase):
    """the ipsec section and the ipsec-spd key of a YAML config"""

    @classmethod
    def yaml_sections(cls):
        return """
ipsec:
  ipv4-inbound-spd-fast-path: false
  security-associations:
    10:
      spi: 1000
      crypto-alg: aes-gcm-256
      crypto-key: 6541346f2e2d3e7b1c9a0d5f8e2b4c6a7d1e3f5a9b8c0d2e4f6a1b3c5d7e9f02
      salt: 0x12345678
      tunnel: { src: 192.0.2.1, dst: 192.0.2.2 }
  security-policy-databases:
    1:
      policies:
        - { direction: outbound, priority: 100, action: bypass, protocol: 50 }
interfaces:
  lo0:
    type: loopback
    state: up
    ipsec-spd: 1
    ip4: { address: 10.0.0.1/24 }
"""

    def test_ipsec(self):
        """ipsec.security-associations and security-policy-databases"""
        self.assertIn("spi 1000", self.vapi.cli("show ipsec sa 0"))
        out = self.vapi.cli("show ipsec spd")
        self.assertIn("bypass", out)
        lo0 = [
            d.sw_if_index
            for d in self.vapi.sw_interface_dump()
            if d.interface_name == "lo0"
        ]
        self.assertIn("spd 1", out)
        bound = [b.sw_if_index for b in self.vapi.ipsec_spd_interface_dump()]
        self.assertEqual(bound, lo0)

    def test_schema_module(self):
        """the ipsec keys are in module ipsec, not in l3"""
        out = self.vapi.cli("show config schema module ipsec no-help")
        self.assertIn("ipsec-spd:", out)
        self.assertIn("security-associations:", out)
        out = self.vapi.cli("show config schema module l3 no-help")
        self.assertNotIn("ipsec-spd:", out)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
