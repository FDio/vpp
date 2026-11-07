# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 IPng Networks GmbH

import unittest

from scapy.layers.inet import ICMP, IP
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether
from scapy.packet import Raw

from asfframework import get_testcase_dirname
from config import config
from framework import VppTestCase
from host_interface import HostInterface
from vpp_papi import VppEnum
from vpp_qemu_utils import (
    create_host_interface,
    create_namespace,
    delete_all_host_interfaces,
    delete_all_namespaces,
    get_interface_info,
)

# The kernel strips the outer tag of a frame received on the veth and hands
# it to af_packet in the tpacket header, so af_packet must put it back with
# the right TPID. Every case has a twin with the same VLAN ids but the other
# outer TPID, in a VRF of its own: a frame restored with the wrong TPID lands
# on the twin, where the destination is not local, and is not answered.
#   kind: (sub_id, outer tag, outer vlan, inner vlan)
SUB_INTERFACES = {
    "dot1q": (1, Dot1Q, 100, 0),
    "dot1ad": (2, Dot1AD, 100, 0),
    "qinq": (3, Dot1Q, 200, 300),
    "qinad": (4, Dot1AD, 200, 300),
}
PAYLOAD = b"\x82\x98" * 16


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
@unittest.skipIf(
    "af_packet" in config.excluded_plugins, "Exclude AF_PACKET plugin tests"
)
class TestAfPacketVlan(VppTestCase):
    """AF_PACKET v2 and v3 receive and send tagged frames"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        dirname = f"{config.tmp_dir}/{get_testcase_dirname(cls.__name__)}"
        cls.ns_history_name = f"{dirname}/history_ns.txt"
        cls.if_history_name = f"{dirname}/history_if.txt"
        delete_all_namespaces(cls.ns_history_name)
        delete_all_host_interfaces(cls.if_history_name)
        cls.ns_name = create_namespace(cls.ns_history_name)
        flags = VppEnum.vl_api_af_packet_flags_t
        cls.parents = {}
        for version in [2, 3]:
            host_if_name, vpp_if_name = create_host_interface(
                cls.if_history_name, cls.ns_name
            )
            mac = f"02:82:98:00:00:0{version}"
            reply = cls.vapi.af_packet_create_v3(
                host_if_name=vpp_if_name,
                hw_addr=mac,
                use_random_hw_addr=False,
                mode=VppEnum.vl_api_af_packet_mode_t.AF_PACKET_API_MODE_ETHERNET,
                flags=(
                    flags.AF_PACKET_API_FLAG_QDISC_BYPASS
                    | (flags.AF_PACKET_API_FLAG_VERSION_2 if version == 2 else 0)
                ),
                num_rx_queues=1,
                num_tx_queues=1,
            )
            cls.vapi.sw_interface_set_flags(sw_if_index=reply.sw_if_index, flags=1)
            cls.parents[version] = {
                "sw_if_index": reply.sw_if_index,
                "vpp_if_name": vpp_if_name,
                "mac": mac,
                "host": HostInterface(cls, cls.ns_name, host_if_name),
                "host_mac": get_interface_info(cls.ns_name, host_if_name)["address"],
                "subs": {},
            }
            for kind, (sub_id, outer_tag, outer, inner) in SUB_INTERFACES.items():
                cls.create_sub_interface(version, kind, sub_id, outer_tag, outer, inner)

    @classmethod
    def create_sub_interface(cls, version, kind, sub_id, outer_tag, outer, inner):
        sub_if_flags = VppEnum.vl_api_sub_if_flags_t
        parent = cls.parents[version]
        flags = sub_if_flags.SUB_IF_API_FLAG_EXACT_MATCH
        flags |= (
            sub_if_flags.SUB_IF_API_FLAG_TWO_TAGS
            if inner
            else sub_if_flags.SUB_IF_API_FLAG_ONE_TAG
        )
        if outer_tag is Dot1AD:
            flags |= sub_if_flags.SUB_IF_API_FLAG_DOT1AD
        sw_if_index = cls.vapi.create_subif(
            sw_if_index=parent["sw_if_index"],
            sub_id=sub_id,
            sub_if_flags=flags,
            outer_vlan_id=outer,
            inner_vlan_id=inner,
        ).sw_if_index
        table_id = version * 10 + sub_id
        cls.vapi.ip_table_add_del_v2(is_add=1, table={"table_id": table_id})
        cls.vapi.sw_interface_set_table(
            sw_if_index=sw_if_index, is_ipv6=0, vrf_id=table_id
        )
        vpp_ip4 = f"10.{version}.{sub_id}.1"
        host_ip4 = f"10.{version}.{sub_id}.2"
        cls.vapi.sw_interface_add_del_address(
            sw_if_index=sw_if_index, prefix=f"{vpp_ip4}/24"
        )
        cls.vapi.ip_neighbor_add_del(
            sw_if_index,
            parent["host_mac"],
            host_ip4,
            flags=VppEnum.vl_api_ip_neighbor_flags_t.IP_API_NEIGHBOR_FLAG_STATIC,
        )
        cls.vapi.sw_interface_set_flags(sw_if_index=sw_if_index, flags=1)
        parent["subs"][kind] = {
            "sw_if_index": sw_if_index,
            "table_id": table_id,
            "tags": [outer_tag, Dot1Q] if inner else [outer_tag],
            "vlans": [outer, inner] if inner else [outer],
            "vpp_ip4": vpp_ip4,
            "host_ip4": host_ip4,
        }

    @classmethod
    def tearDownClass(cls):
        try:
            for parent in getattr(cls, "parents", {}).values():
                parent["host"].disable_capture()
                for sub in parent["subs"].values():
                    cls.vapi.delete_subif(sw_if_index=sub["sw_if_index"])
                    cls.vapi.ip_table_add_del_v2(
                        is_add=0, table={"table_id": sub["table_id"]}
                    )
                cls.vapi.af_packet_delete(host_if_name=parent["vpp_if_name"])
        finally:
            delete_all_host_interfaces(cls.if_history_name)
            delete_all_namespaces(cls.ns_history_name)
            super().tearDownClass()

    def tearDown(self):
        for parent in self.parents.values():
            parent["host"].disable_capture()
        super().tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show interface"))
        self.logger.info(self.vapi.cli("show errors"))

    @staticmethod
    def vlan_ids(packet):
        vlans = []
        layer = packet.payload
        while isinstance(layer, (Dot1Q, Dot1AD)):
            vlans.append(layer.vlan)
            layer = layer.payload
        return vlans

    def run_vlan_case(self, version, kind):
        parent = self.parents[version]
        sub = parent["subs"][kind]
        packet = Ether(src=parent["host_mac"], dst=parent["mac"])
        for tag, vlan in zip(sub["tags"], sub["vlans"]):
            packet = packet / tag(vlan=vlan)
        packet = (
            packet
            / IP(src=sub["host_ip4"], dst=sub["vpp_ip4"])
            / ICMP(id=version, seq=sub["vlans"][-1])
            / Raw(PAYLOAD)
        )
        count = 5
        host = parent["host"]
        host.enable_capture()
        host.add_stream([packet] * count)
        host.start()
        replies = host.get_capture(
            expected_count=count,
            timeout=5,
            filter_out_fn=lambda p: not (
                p.haslayer(ICMP) and p[ICMP].type == 0 and p[IP].src == sub["vpp_ip4"]
            ),
        )
        # The sniffer puts back the stripped outer tag as 0x8100 whatever its
        # TPID was, so only the VLAN ids of the replies can be checked here.
        for reply in replies:
            self.assertEqual(reply[Ether].src, parent["mac"])
            self.assertEqual(reply[Ether].dst, parent["host_mac"])
            self.assertEqual(self.vlan_ids(reply), sub["vlans"])
            self.assertEqual(reply[IP].dst, sub["host_ip4"])
            self.assertEqual(reply[Raw].load, PAYLOAD)


def make_case(version, kind):
    def case(self):
        self.run_vlan_case(version, kind)

    case.__doc__ = f"AF_PACKET v{version} {kind}"
    return case


for version in [2, 3]:
    for kind in SUB_INTERFACES:
        setattr(TestAfPacketVlan, f"test_v{version}_{kind}", make_case(version, kind))
