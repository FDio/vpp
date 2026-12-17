#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (c) 2026 Jiajun Liang.

import hashlib
import re
import socket
import struct
import time
import unittest
from types import SimpleNamespace

from config import config
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
from scapy.layers.ppp import PPP, PPPoED, PPPoED_Tags, PPPoE
from scapy.packet import Raw

from asfframework import VppTestRunner
from framework import VppTestCase
from vpp_papi import VppEnum
from vpp_papi_exceptions import UnexpectedApiReturnValueError
from vpp_papi_provider import CliFailedCommandError
from vpp_pg_interface import CaptureTimeoutError
from vpp_ip_route import VppIpRoute, VppRoutePath


@unittest.skipIf(
    "pppoeclient" in config.excluded_plugins, "Exclude pppoeclient plugin tests"
)
class TestPPPoEClient(VppTestCase):
    """PPPoE client tests."""

    HOST_UNIQ = 0x12345678
    ALL_INTERFACES = 0xFFFFFFFF
    NO_SUCH_ENTRY_RETVAL = -6
    INVALID_VALUE_RETVAL = -7
    INVALID_INTERFACE_RETVAL = -71
    AUTH_USERNAME = "pfsense"
    AUTH_PASSWORD = "admin"
    AC_NAME = b"my-ac"
    SERVICE_NAME = b"internet"
    AUTH_USERNAME_MAX = "u" * 255
    AUTH_PASSWORD_MAX = "p" * 255

    @classmethod
    def setUpClass(cls):
        super(TestPPPoEClient, cls).setUpClass()
        try:
            cls.create_pg_interfaces(range(1))
            cls.pg0.admin_up()
            cls.pg0.config_ip4()
            cls.pg0.config_ip6()
            cls.pg0.resolve_arp()
            cls.pg0.resolve_ndp()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        super(TestPPPoEClient, cls).tearDownClass()

    def setUp(self):
        super(TestPPPoEClient, self).setUp()
        # pem->orphan_control_history is process-wide and survives the
        # per-test client teardown. Without a clear here, orphan PADOs
        # injected by earlier tests leak into any test that asserts on
        # orphan-history totals.
        self.vapi.cli("clear pppoe client history orphan")

    def tearDown(self):
        try:
            self.delete_all_clients()
        finally:
            super(TestPPPoEClient, self).tearDown()

    @staticmethod
    def normalize_interface_name(name):
        if isinstance(name, bytes):
            name = name.decode("ascii")
        return name.rstrip("\x00")

    @staticmethod
    def normalize_api_string(value):
        if isinstance(value, bytes):
            value = value.decode("ascii")
        return value.rstrip("\x00")

    @staticmethod
    def is_not_padi(pkt):
        pppoed = pkt.getlayer(PPPoED)
        return pppoed is None or pppoed.code != 0x09

    @staticmethod
    def is_not_padr(pkt):
        pppoed = pkt.getlayer(PPPoED)
        return pppoed is None or pppoed.code != 0x19

    @staticmethod
    def pppoe_tag(tag_type, tag_value=b""):
        if isinstance(tag_value, str):
            tag_value = tag_value.encode()
        return struct.pack("!HH", tag_type, len(tag_value)) + tag_value

    @staticmethod
    def _push_vlan_layers(pkt, vlan):
        if vlan is None:
            return pkt
        if isinstance(vlan, tuple):
            outer_tpid, outer_vlan, inner_vlan = vlan
            if outer_tpid == 0x88A8:
                return pkt / Dot1AD(vlan=outer_vlan) / Dot1Q(vlan=inner_vlan)
            return pkt / Dot1Q(vlan=outer_vlan) / Dot1Q(vlan=inner_vlan)
        return pkt / Dot1Q(vlan=vlan)

    def make_pado_with_error(self, src_mac, tag_type, message, host_uniq=HOST_UNIQ):
        tags = [self.pppoe_tag(0x0101, b"")]
        if host_uniq is not None:
            tags.append(self.pppoe_tag(0x0103, host_uniq.to_bytes(4, "big")))
        tags.append(self.pppoe_tag(tag_type, message))
        return (
            Ether(dst=self.pg0.local_mac, src=src_mac)
            / PPPoED(code=0x07, sessionid=0)
            / Raw(b"".join(tags))
        )

    def make_pads_with_error(
        self, src_mac, session_id, tag_type, message, host_uniq=HOST_UNIQ
    ):
        tags = [self.pppoe_tag(0x0101, b"")]
        if host_uniq is not None:
            tags.append(self.pppoe_tag(0x0103, host_uniq.to_bytes(4, "big")))
        tags.append(self.pppoe_tag(tag_type, message))
        return (
            Ether(dst=self.pg0.local_mac, src=src_mac)
            / PPPoED(code=0x65, sessionid=session_id)
            / Raw(b"".join(tags))
        )

    def make_pado(
        self,
        src_mac,
        ac_name,
        cookie=None,
        host_uniq=HOST_UNIQ,
        service_name=b"",
        vlan=None,
        extra_tags=None,
    ):
        tags = [self.pppoe_tag(0x0101, service_name)]
        if host_uniq is not None:
            tags.append(self.pppoe_tag(0x0103, host_uniq.to_bytes(4, "big")))
        tags.extend(
            [
                self.pppoe_tag(0x0102, ac_name),
                self.pppoe_tag(0x0104, cookie) if cookie is not None else b"",
            ]
        )
        if extra_tags:
            tags.extend(extra_tags)
        pkt = self._push_vlan_layers(Ether(dst=self.pg0.local_mac, src=src_mac), vlan)
        return pkt / PPPoED(code=0x07, sessionid=0) / Raw(b"".join(tags))

    def make_pads(
        self,
        src_mac,
        session_id,
        ac_name,
        cookie=None,
        host_uniq=HOST_UNIQ,
        service_name=b"",
        vlan=None,
        extra_tags=None,
    ):
        tags = [self.pppoe_tag(0x0101, service_name)]
        if host_uniq is not None:
            tags.append(self.pppoe_tag(0x0103, host_uniq.to_bytes(4, "big")))
        tags.extend(
            [
                self.pppoe_tag(0x0102, ac_name),
                self.pppoe_tag(0x0104, cookie) if cookie is not None else b"",
            ]
        )
        if extra_tags:
            tags.extend(extra_tags)
        pkt = self._push_vlan_layers(Ether(dst=self.pg0.local_mac, src=src_mac), vlan)
        return pkt / PPPoED(code=0x65, sessionid=session_id) / Raw(b"".join(tags))

    def make_malformed_pado(self, src_mac):
        malformed_tags = b"".join(
            [
                self.pppoe_tag(0x0101, b""),
                self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big")),
                struct.pack("!HH", 0x0104, 16) + b"x",
            ]
        )
        return (
            Ether(dst=self.pg0.local_mac, src=src_mac)
            / PPPoED(code=0x07, sessionid=0)
            / Raw(malformed_tags)
        )

    def make_malformed_pads(self, src_mac, session_id):
        malformed_tags = b"".join(
            [
                self.pppoe_tag(0x0101, b""),
                self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big")),
                struct.pack("!HH", 0x0104, 16) + b"x",
            ]
        )
        return (
            Ether(dst=self.pg0.local_mac, src=src_mac)
            / PPPoED(code=0x65, sessionid=session_id)
            / Raw(malformed_tags)
        )

    def make_padt(self, src_mac, session_id, vlan=None):
        pkt = self._push_vlan_layers(Ether(dst=self.pg0.local_mac, src=src_mac), vlan)
        return pkt / PPPoED(code=0xA7, sessionid=session_id)

    def wait_for_client_session(self, expected_session_id, timeout=3):
        deadline = time.time() + timeout
        while time.time() < deadline:
            clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
            if (
                len(clients) == 1
                and clients[0].session_id == expected_session_id
                and clients[0].client_state == 3
            ):
                return clients[0]
            self.sleep(0.1)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.fail(
            "PPPoE client did not reach session %u, current dump: %s"
            % (expected_session_id, clients)
        )

    PPP_LCP = 0xC021
    PPP_PAP = 0xC023
    PPP_CHAP = 0xC223
    PPP_EAP = 0xC227
    PPP_IPCP = 0x8021
    PPP_IPV6CP = 0x8057
    PPP_IP = 0x0021
    PPP_IPV6 = 0x0057
    PPP_CONFREQ = 1
    PPP_CONFACK = 2
    PPP_CONFNAK = 3
    PPP_CONFREJ = 4
    PPP_TERMREQ = 5
    PPP_TERMACK = 6
    CI_AUTHTYPE = 3
    CI_IFACEID = 1
    CI_MRU = 1
    CI_IP_ADDR = 3
    CI_MS_DNS1 = 129
    CI_MS_DNS2 = 131
    CI_COMPRESSTYPE = 2
    VJ_PROTOCOL = 0x002D

    @staticmethod
    def ppp_control_payload(code, ident, options=b""):
        return struct.pack("!BBH", code, ident, 4 + len(options)) + options

    @staticmethod
    def split_ppp_option(options, option_type):
        """Split a PPP configuration-option list into (matching, rest)."""

        matching = b""
        rest = b""
        pos = 0
        while pos + 2 <= len(options):
            opt_len = options[pos + 1]
            if opt_len < 2 or pos + opt_len > len(options):
                rest += options[pos:]
                break
            option = options[pos : pos + opt_len]
            if options[pos] == option_type:
                matching += option
            else:
                rest += option
            pos += opt_len
        return matching, rest

    def make_ppp_session_packet(self, src_mac, session_id, proto, payload, vlan=None):
        pkt = self._push_vlan_layers(Ether(dst=self.pg0.local_mac, src=src_mac), vlan)
        return pkt / PPPoE(sessionid=session_id) / PPP(proto=proto) / Raw(payload)

    def parse_ppp_control(self, pkt, proto):
        ppp = pkt.getlayer(PPP)
        if ppp is None or ppp.proto != proto:
            return None
        raw = bytes(ppp.payload)
        if len(raw) < 4:
            return None
        code, ident, length = struct.unpack("!BBH", raw[:4])
        if length < 4 or length > len(raw):
            return None
        return code, ident, raw[4:length]

    def wait_for_ppp_control(self, proto, code, ident=None, timeout=10):
        def is_wanted(pkt):
            parsed = self.parse_ppp_control(pkt, proto)
            if parsed is None or parsed[0] != code:
                return False
            return ident is None or parsed[1] == ident

        pkt = self.pg0.wait_for_packet(
            timeout=timeout, filter_out_fn=lambda p: not is_wanted(p)
        )
        return self.parse_ppp_control(pkt, proto)

    def wait_for_ppp_control_session(
        self, session_id, proto, code, ident=None, timeout=10
    ):
        def is_wanted(pkt):
            pppoe = pkt.getlayer(PPPoE)
            if pppoe is None or pppoe.sessionid != session_id:
                return False
            parsed = self.parse_ppp_control(pkt, proto)
            if parsed is None or parsed[0] != code:
                return False
            return ident is None or parsed[1] == ident

        pkt = self.pg0.wait_for_packet(
            timeout=timeout, filter_out_fn=lambda p: not is_wanted(p)
        )
        return self.parse_ppp_control(pkt, proto)

    def get_ip6_ll_section(self, if_name):
        out = self.vapi.cli("show ip6-ll")
        header = f"IP6-link-local:{if_name}, fib_index:"
        lines = out.splitlines()
        collecting = False
        section = []
        for line in lines:
            if line.startswith("IP6-link-local:"):
                if collecting:
                    break
                if line.startswith(header):
                    collecting = True
            if collecting:
                section.append(line)
        return "\n".join(section)

    def get_node_error_count(self, node_name, reason_substr):
        out = self.vapi.cli("show errors")
        total = 0
        for line in out.splitlines():
            if not line.strip() or line.lstrip().startswith("Name"):
                continue
            # Current VPP format:
            #   <name> <count> <unit> <severity> <node> <reason>
            # (the name may itself contain spaces).
            m = re.match(
                r"^\s*(.*?)\s+(\d+)\s+(\S+)\s+(?:info|error)\s+(\S+)\s+(.*)$",
                line,
            )
            if m:
                name, count, node, reason = (
                    m.group(1),
                    m.group(2),
                    m.group(4),
                    m.group(5),
                )
                if node == node_name and (
                    reason_substr in name or reason_substr in reason
                ):
                    total += int(count)
                continue
            # Legacy format: <count> <node> <reason>
            parts = line.split(None, 2)
            if len(parts) < 3 or not parts[0].isdigit():
                continue
            if parts[1] == node_name and reason_substr in parts[2]:
                total += int(parts[0])
        return total

    def renegotiate_ncp_from_opened(
        self,
        ac_mac,
        session_id,
        proto,
        peer_ident,
        peer_opts,
        expected_opt_type=None,
        expected_opt_value=None,
        nak_opt=None,
        reject_opt_type=None,
        timeout=10,
    ):
        """Drive NCP renegotiation from OPENED without depending on ACK/Conf-Req arrival order."""
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, session_id, proto, self.PPP_CONFREQ, peer_ident, peer_opts
        )
        got_peer_ack = False
        acked_client_req = False
        deadline = time.time() + timeout
        while not (got_peer_ack and acked_client_req):
            remaining = deadline - time.time()
            self.assertGreater(
                remaining,
                0,
                f"timed out renegotiating proto=0x{proto:04x} "
                f"(got_peer_ack={got_peer_ack}, acked_client_req={acked_client_req})",
            )

            def _is_relevant(pkt):
                pppoe = pkt.getlayer(PPPoE)
                if pppoe is None or pppoe.sessionid != session_id:
                    return False
                parsed = self.parse_ppp_control(pkt, proto)
                if parsed is None:
                    return False
                code, ident, _ = parsed
                return (code == self.PPP_CONFACK and ident == peer_ident) or (
                    code == self.PPP_CONFREQ
                )

            pkt = self.pg0.wait_for_packet(
                timeout=min(remaining, 2.0), filter_out_fn=lambda p: not _is_relevant(p)
            )
            code, ident, opts = self.parse_ppp_control(pkt, proto)
            if code == self.PPP_CONFACK and ident == peer_ident:
                got_peer_ack = True
                continue
            if code == self.PPP_CONFREQ and not acked_client_req:
                if reject_opt_type is not None:
                    rej_opt, _ = self.split_ppp_option(opts, reject_opt_type)
                    if rej_opt:
                        self.send_ppp_control(
                            ac_mac, session_id, proto, self.PPP_CONFREJ, ident, rej_opt
                        )
                        continue
                if expected_opt_type is not None and expected_opt_value is not None:
                    found_opt, _ = self.split_ppp_option(opts, expected_opt_type)
                    if not found_opt or found_opt[2:] != expected_opt_value:
                        self.send_ppp_control(
                            ac_mac,
                            session_id,
                            proto,
                            self.PPP_CONFNAK,
                            ident,
                            nak_opt,
                        )
                        continue
                self.send_ppp_control(
                    ac_mac, session_id, proto, self.PPP_CONFACK, ident, opts
                )
                acked_client_req = True

    def send_ppp_control(
        self, ac_mac, session_id, proto, code, ident, options=b"", vlan=None
    ):
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac_mac,
                    session_id,
                    proto,
                    self.ppp_control_payload(code, ident, options),
                    vlan=vlan,
                )
            ]
        )
        self.pg_start()

    def negotiate_lcp(self, ac_mac, session_id, our_ident=0x41, vlan=None):
        """Bring the client's LCP to OPENED without an authentication phase.

        As a PPPoE client, lcp_wantoptions.neg_upap is disabled so the client
        must never ask the BRAS to authenticate to it; ACK its options directly
        and exchange our own empty Configure-Request.
        """

        _, ident, options = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        auth, rest = self.split_ppp_option(options, self.CI_AUTHTYPE)
        self.assertEqual(
            auth, b"", "client must not ask the peer to authenticate with PAP"
        )

        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_LCP,
            self.PPP_CONFACK,
            ident,
            rest,
            vlan=vlan,
        )
        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_LCP,
            self.PPP_CONFREQ,
            our_ident,
            vlan=vlan,
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=our_ident)

    def negotiate_ipv6cp(self, ac_mac, session_id, our_ident=0x51, vlan=None):
        code, ident, options = self.wait_for_ppp_control(
            self.PPP_IPV6CP, self.PPP_CONFREQ
        )
        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_IPV6CP,
            self.PPP_CONFACK,
            ident,
            options,
            vlan=vlan,
        )

        our_options = struct.pack("!BB", self.CI_IFACEID, 10) + bytes.fromhex(
            "0200000000000001"
        )
        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_IPV6CP,
            self.PPP_CONFREQ,
            our_ident,
            our_options,
            vlan=vlan,
        )
        self.wait_for_ppp_control(self.PPP_IPV6CP, self.PPP_CONFACK, ident=our_ident)

    def assert_ipv6cp_opened(self):
        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("ipv6cp OPENED", output)

    def set_client_auth(self, sw_if_index, username, password):
        """Apply PPP username/password via pppoeclient_set_options."""
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        client_index = 0xFFFFFFFF
        for c in clients:
            if c.pppox_sw_if_index == sw_if_index:
                client_index = c.pppoeclient_index
                break
        return self.vapi.pppoeclient_set_options(
            pppoeclient_index=client_index,
            username=username,
            password=password,
        )

    def dump_control_history(self, pppoeclient_index=0, orphan=False, **filters):
        """Fetch raw control history via simplified API and apply test filters in Python."""
        events = list(
            self.vapi.pppoeclient_control_history_dump(
                pppoeclient_index=pppoeclient_index, orphan=orphan
            )
        )
        out = []
        for e in events:
            if (
                filters.get("filter_min_age_msec")
                and e.age_msec < filters["min_age_msec"]
            ):
                continue
            if (
                filters.get("filter_max_age_msec")
                and e.age_msec > filters["max_age_msec"]
            ):
                continue
            if filters.get("filter_code") and e.code != filters["code"]:
                continue
            if (
                filters.get("filter_peer_mac")
                and str(e.peer_mac).lower() != filters["peer_mac"].lower()
            ):
                continue
            if (
                filters.get("filter_sw_if_index")
                and e.sw_if_index != filters["sw_if_index"]
            ):
                continue
            if (
                filters.get("filter_session_id")
                and e.session_id != filters["session_id"]
            ):
                continue
            if (
                filters.get("filter_client_state")
                and e.client_state != filters["client_state"]
            ):
                continue
            if (
                filters.get("filter_disposition")
                and e.disposition != filters["disposition"]
            ):
                continue
            if filters.get("filter_host_uniq_present") and bool(
                e.host_uniq_present
            ) != bool(filters["host_uniq_present"]):
                continue
            if filters.get("filter_host_uniq") and e.host_uniq != filters["host_uniq"]:
                continue
            if filters.get("filter_has_cookie") and bool(e.cookie_len > 0) != bool(
                filters["has_cookie"]
            ):
                continue
            if (
                filters.get("filter_cookie_len")
                and e.cookie_len != filters["cookie_len"]
            ):
                continue
            if filters.get("filter_cookie_value"):
                want_len = filters.get("cookie_value_len", 0)
                want_val = filters.get("cookie_value", b"")[:want_len]
                if (
                    e.cookie_value_len != want_len
                    or bytes(e.cookie_value[: e.cookie_value_len]) != want_val
                ):
                    continue
            if filters.get("filter_has_service_name") and bool(
                self.normalize_api_string(e.service_name)
            ) != bool(filters["has_service_name"]):
                continue
            if filters.get("filter_service_name_truncated") and bool(
                e.service_name_truncated
            ) != bool(filters["service_name_truncated"]):
                continue
            if (
                filters.get("filter_service_name")
                and self.normalize_api_string(e.service_name) != filters["service_name"]
            ):
                continue
            if filters.get("filter_has_ac_name") and bool(
                self.normalize_api_string(e.ac_name)
            ) != bool(filters["has_ac_name"]):
                continue
            if filters.get("filter_ac_name_truncated") and bool(
                e.ac_name_truncated
            ) != bool(filters["ac_name_truncated"]):
                continue
            if (
                filters.get("filter_ac_name")
                and self.normalize_api_string(e.ac_name) != filters["ac_name"]
            ):
                continue
            if filters.get("filter_has_raw_tags") and bool(e.raw_tags_len > 0) != bool(
                filters["has_raw_tags"]
            ):
                continue
            if (
                filters.get("filter_raw_tags_len")
                and e.raw_tags_len != filters["raw_tags_len"]
            ):
                continue
            if filters.get("filter_raw_tags_truncated") and bool(
                e.raw_tags_truncated
            ) != bool(filters["raw_tags_truncated"]):
                continue
            if filters.get("filter_has_error_tag") and bool(
                e.error_tag_type != 0
            ) != bool(filters["has_error_tag"]):
                continue
            if filters.get("filter_cookie_value_truncated") and bool(
                e.cookie_value_truncated
            ) != bool(filters["cookie_value_truncated"]):
                continue
            if (
                filters.get("filter_error_tag_type")
                and e.error_tag_type != filters["error_tag_type"]
            ):
                continue
            if filters.get("filter_parse_error") and bool(e.parse_error) != bool(
                filters["parse_error"]
            ):
                continue
            if filters.get("parse_errors_only") and not e.parse_error:
                continue
            if (
                filters.get("filter_match_reason")
                and e.match_reason != filters["match_reason"]
            ):
                continue
            if (
                filters.get("filter_min_match_score")
                and e.match_score < filters["min_match_score"]
            ):
                continue
            if (
                filters.get("filter_min_candidate_count")
                and e.candidate_count < filters["min_candidate_count"]
            ):
                continue
            if (
                filters.get("filter_top_match_reason")
                and e.top_match_reason != filters["top_match_reason"]
            ):
                continue
            if (
                filters.get("filter_min_top_match_score")
                and e.top_match_score < filters["min_top_match_score"]
            ):
                continue
            if (
                filters.get("filter_min_top_match_count")
                and e.top_match_count < filters["min_top_match_count"]
            ):
                continue
            out.append(e)
        max_events = filters.get("max_events", 0)
        if max_events > 0 and len(out) > max_events:
            out = out[-max_events:]
        return out

    def summarize_control_history(self, pppoeclient_index=0, orphan=False, **filters):
        """Summarize dumped control-history events in Python matching CLI/API counters."""
        events = self.dump_control_history(
            pppoeclient_index=pppoeclient_index, orphan=orphan, **filters
        )
        reason_names = {
            0: "none",
            1: "host_uniq",
            2: "ac_name",
            3: "service_name",
            4: "any",
            5: "cookie",
            6: "unique",
            7: "session",
            8: "ac_and_service",
            9: "ac_mac",
            10: "ac_mac_and_service",
            11: "cookie_and_service",
        }
        s = SimpleNamespace(
            matched_events=len(events),
            min_age_msec=min((e.age_msec for e in events), default=0),
            max_age_msec=max((e.age_msec for e in events), default=0),
            pado_count=sum(1 for e in events if e.code == 0x07),
            pads_count=sum(1 for e in events if e.code == 0x65),
            padt_count=sum(1 for e in events if e.code == 0xA7),
            accepted_count=sum(1 for e in events if e.disposition == 1),
            ignored_count=sum(1 for e in events if e.disposition == 2),
            error_count=sum(1 for e in events if e.disposition == 3),
            orphan_count=sum(1 for e in events if e.disposition == 4),
            discovery_state_count=sum(1 for e in events if e.client_state == 1),
            request_state_count=sum(1 for e in events if e.client_state == 2),
            session_state_count=sum(1 for e in events if e.client_state == 3),
            unknown_state_count=sum(1 for e in events if e.client_state == 0),
            parse_error_count=sum(1 for e in events if e.parse_error),
            host_uniq_present_count=sum(1 for e in events if e.host_uniq_present),
            cookie_present_count=sum(1 for e in events if e.cookie_len > 0),
            service_name_count=sum(
                1 for e in events if self.normalize_api_string(e.service_name)
            ),
            ac_name_count=sum(
                1 for e in events if self.normalize_api_string(e.ac_name)
            ),
            raw_tags_count=sum(1 for e in events if e.raw_tags_len > 0),
            error_tag_count=sum(1 for e in events if e.error_tag_type != 0),
            service_name_truncated_count=sum(
                1 for e in events if e.service_name_truncated
            ),
            ac_name_truncated_count=sum(1 for e in events if e.ac_name_truncated),
            cookie_value_truncated_count=sum(
                1 for e in events if e.cookie_value_truncated
            ),
            raw_tags_truncated_count=sum(1 for e in events if e.raw_tags_truncated),
            ambiguous_events_count=sum(1 for e in events if e.top_match_count > 1),
            max_match_score=max((e.match_score for e in events), default=0),
            max_candidate_count=max((e.candidate_count for e in events), default=0),
            max_top_match_score=max((e.top_match_score for e in events), default=0),
            max_top_match_count=max((e.top_match_count for e in events), default=0),
        )
        for code, name in reason_names.items():
            setattr(
                s,
                f"match_{name}_count",
                sum(1 for e in events if e.match_reason == code),
            )
            setattr(
                s,
                f"top_match_{name}_count",
                sum(1 for e in events if e.top_match_reason == code),
            )
        return s

    def establish_session(
        self,
        ac_mac="02:00:00:00:00:22",
        ac_name=None,
        session_id=0x1234,
        pppox_sw_if_index=None,
    ):
        if pppox_sw_if_index is None:
            pppox_sw_if_index = self.add_client()
        ac_name = ac_name or self.AC_NAME

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        pado = self.make_pado(ac_mac, ac_name)
        self.pg0.enable_capture()
        self.pg0.add_stream([pado])
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), ac_mac)

        pads = self.make_pads(ac_mac, session_id, ac_name)
        self.pg0.add_stream([pads])
        self.pg_start()

        self.wait_for_client_session(session_id)
        return pppox_sw_if_index, session_id, ac_mac

    def delete_all_clients(self):
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        # VPP's pool_put pushes freed indices onto a LIFO free stack, so
        # deleting in pool-iteration order leaves the highest index on top
        # and the next add_client() reuses that instead of index 0. Many
        # tests hardcode `set pppoe client 0` / `pppoeclient_index=0`, so
        # we reverse here to keep index 0 at the top of the free stack.
        for client in reversed(clients):
            self.vapi.pppoeclient_add_del(
                is_add=False,
                sw_if_index=client.sw_if_index,
                host_uniq=client.host_uniq,
            )

    def add_client(
        self,
        service_name=None,
        configured_ac_name=None,
        host_uniq=HOST_UNIQ,
    ):
        kwargs = {
            "is_add": True,
            "sw_if_index": self.pg0.sw_if_index,
            "host_uniq": host_uniq,
        }
        if service_name is not None:
            if isinstance(service_name, bytes):
                service_name = service_name.decode("ascii")
            kwargs["service_name"] = service_name
        if configured_ac_name is not None:
            if isinstance(configured_ac_name, bytes):
                configured_ac_name = configured_ac_name.decode("ascii")
            kwargs["configured_ac_name"] = configured_ac_name

        response = self.vapi.pppoeclient_add_del(**kwargs)

        self.assertEqual(response.retval, 0)
        self.assertNotEqual(response.pppox_sw_if_index, self.ALL_INTERFACES)

        interface_dump = self.vapi.sw_interface_dump(
            sw_if_index=response.pppox_sw_if_index
        )
        self.assertEqual(len(interface_dump), 1)
        self.assertEqual(interface_dump[0].sw_if_index, response.pppox_sw_if_index)
        self.assertTrue(
            self.normalize_interface_name(interface_dump[0].interface_name).startswith(
                "pppox"
            )
        )

        return response.pppox_sw_if_index

    def wait_for_client_state(
        self, host_uniq, expected_state, expected_session_id, timeout=3
    ):
        deadline = time.time() + timeout
        while time.time() < deadline:
            clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
            for client in clients:
                if client.host_uniq != host_uniq:
                    continue
                if (
                    client.client_state == expected_state
                    and client.session_id == expected_session_id
                ):
                    return client
            self.sleep(0.1)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.fail(
            "PPPoE client %u did not reach state %u session %u, current dump: %s"
            % (host_uniq, expected_state, expected_session_id, clients)
        )

    def wait_for_condition(self, fn, desc, timeout=3):
        """Poll fn() (returning (ok: bool, detail: object)) until ok or timeout."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            ok, detail = fn()
            if ok:
                return detail
            self.sleep(0.1)
        self.fail(
            "Timed out waiting for condition: %s, last detail: %s" % (desc, detail)
        )

    def remove_client(self):
        response = self.vapi.pppoeclient_add_del(
            is_add=False,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
        )
        self.assertEqual(response.retval, 0)

    def test_pppoe_interface_creation(self):
        """Create and delete a PPPoE client."""

        pppox_sw_if_index = self.add_client()

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.pg0.sw_if_index)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].sw_if_index, self.pg0.sw_if_index)
        self.assertEqual(clients[0].host_uniq, self.HOST_UNIQ)
        self.assertEqual(clients[0].pppox_sw_if_index, pppox_sw_if_index)
        self.assertEqual(clients[0].session_id, 0)
        self.assertEqual(clients[0].client_state, 1)
        self.assertEqual(clients[0].use_peer_dns, 0)
        self.assertEqual(clients[0].add_default_route4, 0)
        self.assertEqual(clients[0].add_default_route6, 0)
        self.assertEqual(clients[0].dhcp6_ia_na_enabled, 0)
        self.assertEqual(clients[0].dhcp6_pd_enabled, 0)
        self.assertEqual(clients[0].peer_dns6_count, 0)

        other_clients = self.vapi.pppoeclient_dump(sw_if_index=0xFFFFFFFE)
        self.assertEqual(len(other_clients), 0)

        all_clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(all_clients), 1)
        self.assertEqual(all_clients[0].sw_if_index, self.pg0.sw_if_index)
        self.assertEqual(all_clients[0].host_uniq, self.HOST_UNIQ)
        self.assertEqual(all_clients[0].pppox_sw_if_index, pppox_sw_if_index)

        self.remove_client()

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 0)

    def test_pppoe_vlan_subif_dispatch(self):
        """A client on a VLAN sub-interface must match tagged frames on the parent."""

        vlan = 100
        subif = self.vapi.create_vlan_subif(sw_if_index=self.pg0.sw_if_index, vlan=vlan)
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)

        try:
            self.pg0.enable_capture()
            response = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=sub_sw_if_index,
                host_uniq=self.HOST_UNIQ,
            )
            self.assertEqual(response.retval, 0)

            clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
            self.assertEqual(len(clients), 1)
            self.assertEqual(clients[0].sw_if_index, sub_sw_if_index)

            # The client's PADI is emitted on the parent port with the
            # sub-interface's VLAN tag.
            padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.assertTrue(padi.haslayer(Dot1Q))
            self.assertEqual(padi[Dot1Q].vlan, vlan)

            # A tagged PADO injected on the parent port must reach the
            # sub-interface client (dispatch VLAN demux).
            ac_mac = "02:00:00:00:00:44"
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=vlan)])
            self.pg_start()
            padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.assertEqual(padr[Ether].dst.lower(), ac_mac)
            self.assertTrue(padr.haslayer(Dot1Q))
            self.assertEqual(padr[Dot1Q].vlan, vlan)

            session_id = 0x2345
            self.pg0.add_stream(
                [self.make_pads(ac_mac, session_id, self.AC_NAME, vlan=vlan)]
            )
            self.pg_start()
            self.wait_for_client_session(session_id)

            # Tagged session data must reach the native PPP state machine:
            # negotiate LCP over tagged session frames.
            self.negotiate_lcp(ac_mac, session_id, vlan=vlan)
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub_sw_if_index)

    def test_pppoe_wildcard_subif_learns_session_vlan(self):
        """A wildcard sub-interface must learn the session VLAN for the raw PADT."""

        vlan = 321
        subif = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=vlan,
            outer_vlan_id=vlan,
            # ONE_TAG without EXACT_MATCH: matches any outer VLAN, so the
            # concrete VLAN is only known from the frames the BAS sends.
            sub_if_flags=VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_ONE_TAG,
        )
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)

        try:
            self.pg0.enable_capture()
            response = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=sub_sw_if_index,
                host_uniq=self.HOST_UNIQ,
            )
            self.assertEqual(response.retval, 0)

            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

            ac_mac = "02:00:00:00:00:45"
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=vlan)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            session_id = 0x2346
            self.pg0.add_stream(
                [self.make_pads(ac_mac, session_id, self.AC_NAME, vlan=vlan)]
            )
            self.pg_start()
            self.wait_for_client_session(session_id)

            output = self.vapi.cli("show pppoe client debug")
            self.assertIn(
                "vlan session learned n-tags 1 dot1ad 0 outer %u inner 0" % vlan,
                output,
            )
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub_sw_if_index)

    def test_pppoe_wildcard_subif_all_clients_learn_session_vlan(self):
        """Every client sharing a wildcard sub-interface must learn its VLAN."""

        vlan = 322
        subif = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=vlan,
            outer_vlan_id=vlan,
            sub_if_flags=VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_ONE_TAG,
        )
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)
        host_uniq2 = self.HOST_UNIQ + 1

        try:
            self.pg0.enable_capture()
            for host_uniq in (self.HOST_UNIQ, host_uniq2):
                response = self.vapi.pppoeclient_add_del(
                    is_add=True, sw_if_index=sub_sw_if_index, host_uniq=host_uniq
                )
                self.assertEqual(response.retval, 0)

            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

            # Only the second client is driven to SESSION.  The first client
            # is the dispatch match winner and would otherwise be the only
            # one to learn the concrete wildcard VLAN.
            ac_mac = "02:00:00:00:00:48"
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pado(ac_mac, self.AC_NAME, host_uniq=host_uniq2, vlan=vlan)]
            )
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            session_id = 0x2348
            self.pg0.add_stream(
                [
                    self.make_pads(
                        ac_mac,
                        session_id,
                        self.AC_NAME,
                        host_uniq=host_uniq2,
                        vlan=vlan,
                    )
                ]
            )
            self.pg_start()

            deadline = time.time() + 3
            while time.time() < deadline:
                clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
                if any(
                    c.session_id == session_id and c.client_state == 3 for c in clients
                ):
                    break
                self.sleep(0.1)
            else:
                self.fail("second wildcard client did not reach SESSION")

            output = self.vapi.cli("show pppoe client debug")
            learned = "vlan session learned n-tags 1 dot1ad 0 outer %u inner 0" % vlan
            self.assertEqual(output.count(learned), 1, output)
            self.assertEqual(output.count("vlan session unlearned"), 1, output)

            # Now drive the first client to SESSION as well and verify both
            # clients independently track their own learned session VLAN.
            ac_mac1 = "02:00:00:00:00:49"
            session_id1 = 0x2349
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_pado(
                        ac_mac1, self.AC_NAME, host_uniq=self.HOST_UNIQ, vlan=vlan
                    )
                ]
            )
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            self.pg0.add_stream(
                [
                    self.make_pads(
                        ac_mac1,
                        session_id1,
                        self.AC_NAME,
                        host_uniq=self.HOST_UNIQ,
                        vlan=vlan,
                    )
                ]
            )
            self.pg_start()
            self.wait_for_client_state(self.HOST_UNIQ, 3, session_id1)

            output = self.vapi.cli("show pppoe client debug")
            self.assertEqual(output.count(learned), 2, output)
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub_sw_if_index)

    def test_pppoe_client_cleaned_when_access_subif_deleted(self):
        """Deleting the access sub-interface must delete its client."""

        vlan = 200
        subif = self.vapi.create_vlan_subif(sw_if_index=self.pg0.sw_if_index, vlan=vlan)
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)

        response = self.vapi.pppoeclient_add_del(
            is_add=True, sw_if_index=sub_sw_if_index, host_uniq=self.HOST_UNIQ
        )
        self.assertEqual(response.retval, 0)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)

        # The interface add/del callback must stop and free the client
        # before the sw_if_index is recycled.
        self.vapi.delete_subif(sub_sw_if_index)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 0)

    def test_pppoe_session_tcp_mss_clamp_odd_offset(self):
        """Clamp an MSS option at an odd offset and keep the TCP checksum valid."""

        pppox_sw_if_index, session_id, ac_mac = self.establish_session()
        # Enable IPv4 on the pppox interface so ip4-input forwards the frame;
        # the destination is on pg0's connected subnet, giving us a capture
        # point for the rewritten packet.
        self.vapi.sw_interface_add_del_address(
            sw_if_index=pppox_sw_if_index, prefix="192.0.2.1/32"
        )
        try:
            # Pin the MTU: pppox interfaces are recycled and a previous test may
            # have left a jumbo MTU behind, which would disable clamping.
            self.vapi.sw_interface_set_mtu(pppox_sw_if_index, [1500, 0, 0, 0])

            tcp = TCP(
                sport=1234,
                dport=80,
                flags="S",
                options=[("NOP", None), ("MSS", 2000), ("EOL", None)],
            )
            ip = IP(src="10.9.0.1", dst=self.pg0.remote_ip4) / tcp
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, session_id, self.PPP_IP, bytes(ip)
                    )
                ]
            )
            self.pg_start()

            rx = self.pg0.wait_for_packet(
                timeout=10,
                filter_out_fn=lambda pkt: not (pkt.haslayer(IP) and pkt.haslayer(TCP)),
            )
            mss_options = [opt for opt in rx[TCP].options if opt[0] == "MSS"]
            self.assertEqual(len(mss_options), 1)
            self.assertEqual(mss_options[0][1], 1460)
            self.assert_tcp_checksum_valid(rx)
        finally:
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pppox_sw_if_index, prefix="192.0.2.1/32", is_add=False
            )

    def test_pppoe_session_ipv6_nonfirst_fragment_not_clamped(self):
        """A non-first IPv6 fragment must not be mistaken for a TCP header."""

        pppox_sw_if_index, session_id, ac_mac = self.establish_session()
        self.vapi.sw_interface_add_del_address(
            sw_if_index=pppox_sw_if_index, prefix="fd00:9::2/64"
        )
        try:
            self.vapi.sw_interface_set_mtu(pppox_sw_if_index, [1500, 0, 0, 0])

            fake_tcp = TCP(
                sport=1234,
                dport=80,
                flags="S",
                options=[("NOP", None), ("MSS", 2000), ("EOL", None)],
            )
            fragment = IPv6ExtHdrFragment(offset=1, m=1, nh=6, id=1) / fake_tcp
            ip6 = IPv6(src="fd00:9::1", dst=self.pg0.remote_ip6) / fragment
            # Scapy does not dissect a non-first fragment's payload as TCP, so
            # compare the raw fragment payload instead of parsed options.
            ip6_bytes = bytes(ip6)
            expected_payload = ip6_bytes[40 + 8 :]
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, session_id, self.PPP_IPV6, bytes(ip6)
                    )
                ]
            )
            self.pg_start()

            rx = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda pkt: not pkt.haslayer(IPv6)
            )
            rx_payload = bytes(rx[IPv6ExtHdrFragment].payload)
            self.assertEqual(rx_payload, expected_payload)
        finally:
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pppox_sw_if_index, prefix="fd00:9::2/64", is_add=False
            )

    def test_pppoe_session_output_reports_chained_pppoe_length(self):
        """TX jumbo requires confirmed RFC 4638 PPP-Max-Payload; unconfirmed >1492B TX must be dropped."""

        ac_mac = "02:00:00:00:00:22"
        session_id = 0x1234
        max_payload_tag = self.pppoe_tag(0x0120, struct.pack("!H", 4500))

        # Positive case: negotiate RFC 4638 PPP-Max-Payload=4500 and verify 4000B chained TX.
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            mtu=4500,
            mru=4500,
        )
        self.assertEqual(resp.retval, 0)
        pppox_sw_if_index = resp.pppox_sw_if_index

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado(ac_mac, self.AC_NAME, extra_tags=[max_payload_tag])]
        )
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac, session_id, self.AC_NAME, extra_tags=[max_payload_tag]
                )
            ]
        )
        self.pg_start()
        self.wait_for_client_session(session_id)
        self.vapi.sw_interface_set_mtu(pppox_sw_if_index, [4500, 0, 0, 0])

        route = VppIpRoute(
            self,
            "10.10.10.2",
            32,
            [VppRoutePath("0.0.0.0", pppox_sw_if_index)],
        )
        route.add_vpp_config()

        payload_len = 4000
        big = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst="10.10.10.2")
            / Raw(b"\xa5" * payload_len)
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([big])
        self.pg_start()

        rx = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=lambda pkt: not pkt.haslayer(PPPoE)
        )
        self.assertEqual(rx[PPPoE].sessionid, session_id)
        self.assertEqual(rx[PPPoE].len, payload_len + 20 + 2)
        route.remove_vpp_config()
        self.delete_all_clients()

        # Negative case: without RFC 4638 confirmation, TX payload > 1492B must be dropped
        # even if operator raises the pppox interface L3 MTU manually.
        pppox_sw_if_index, sid2, ac_mac2 = self.establish_session(session_id=0x1235)
        self.vapi.sw_interface_set_mtu(pppox_sw_if_index, [9000, 0, 0, 0])
        route2 = VppIpRoute(
            self,
            "10.10.10.3",
            32,
            [VppRoutePath("0.0.0.0", pppox_sw_if_index)],
        )
        route2.add_vpp_config()
        try:
            oversize = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="10.10.10.3")
                / Raw(b"\xbb" * (1500 - 20))
            )
            self.pg0.enable_capture()
            self.pg0.add_stream([oversize])
            self.pg_start()
            self.pg0.assert_nothing_captured(
                timeout=0.3,
                filter_out_fn=lambda pkt: not (
                    pkt.haslayer(PPPoE)
                    and pkt[PPPoE].sessionid == sid2
                    and pkt.haslayer(PPP)
                    and pkt[PPP].proto == self.PPP_IP
                ),
            )

            exact_1492 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="10.10.10.3")
                / Raw(b"\xcc" * (1492 - 20))
            )
            self.pg0.enable_capture()
            self.pg0.add_stream([exact_1492])
            self.pg_start()
            rx_ok = self.pg0.wait_for_packet(
                timeout=10,
                filter_out_fn=lambda pkt: not (
                    pkt.haslayer(PPPoE)
                    and pkt[PPPoE].sessionid == sid2
                    and pkt.haslayer(PPP)
                    and pkt[PPP].proto == self.PPP_IP
                ),
            )
            self.assertEqual(rx_ok[PPPoE].len, 1492 + 2)
        finally:
            route2.remove_vpp_config()

    def test_pppoe_discovery_rejects_pado_declared_length_beyond_frame(self):
        """A PADO declaring more payload than the frame carries must be dropped."""

        pppox_sw_if_index = self.add_client()
        self.pg0.enable_capture()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # Valid Host-Uniq + END-OF-LIST tags, but the PPPoE length field
        # claims 1280 bytes although only a handful are present.  Before the
        # fix the parser trusted the declared length and accepted the PADO.
        ac_mac = "02:00:00:00:00:43"
        tags = self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big"))
        tags += self.pppoe_tag(0x0000, b"")
        pppoe = b"\x11\x07\x00\x00" + struct.pack("!H", 0x0500) + tags
        eth = Ether(dst=padi[Ether].src, src=ac_mac, type=0x8863)
        self.pg0.add_stream([Ether(bytes(eth) + pppoe)])
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(timeout=0.5, filter_out_fn=self.is_not_padr)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)

    def test_pppoe_discovery_rejects_pado_length_spanning_pppoe_header(self):
        """A declared length bigger than the real payload must be dropped even
        when it still fits the header-inclusive byte count."""

        pppox_sw_if_index = self.add_client()
        self.pg0.enable_capture()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # Payload is 12 bytes (Host-Uniq TLV + END-OF-LIST), but the length
        # field claims 18: that fits the 6+12 bytes physically present
        # (header inclusive), so a parser that forgets the fixed 6-byte
        # PPPoE header accepts it and copies header slack into raw_tags.
        ac_mac = "02:00:00:00:00:47"
        tags = self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big"))
        tags += self.pppoe_tag(0x0000, b"")
        pppoe = b"\x11\x07\x00\x00" + struct.pack("!H", 18) + tags
        eth = Ether(dst=padi[Ether].src, src=ac_mac, type=0x8863)
        self.pg0.add_stream([Ether(bytes(eth) + pppoe)])
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(timeout=0.5, filter_out_fn=self.is_not_padr)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)

    def test_pppoe_session_input_handles_truncated_frame(self):
        """A session frame without a complete PPPoE header must not break state."""

        _, session_id, ac_mac = self.establish_session()

        eth = Ether(dst=self.pg0.local_mac, src=ac_mac, type=0x8864)
        self.pg0.add_stream([Ether(bytes(eth))])
        self.pg_start()
        self.sleep(0.2)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].session_id, session_id)
        self.assertEqual(clients[0].client_state, 3)

    def test_pppoe_dhcp6_runtime_observability(self):
        """Expose DHCPv6 IA-NA and PD runtime state through the client dump."""

        pppox_sw_if_index = self.add_client()

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.pg0.sw_if_index)
        self.assertEqual(clients[0].dhcp6_ia_na_enabled, 0)
        self.assertEqual(clients[0].dhcp6_pd_enabled, 0)

        self.vapi.dhcp6_client_enable_disable(
            sw_if_index=pppox_sw_if_index, enable=True
        )
        self.vapi.dhcp6_pd_client_enable_disable(
            sw_if_index=pppox_sw_if_index, prefix_group="pppoe-test-pd", enable=True
        )
        try:
            clients = self.vapi.pppoeclient_dump(sw_if_index=self.pg0.sw_if_index)
            self.assertEqual(clients[0].dhcp6_ia_na_enabled, 1)
            self.assertEqual(clients[0].dhcp6_pd_enabled, 1)
            self.assertEqual(
                self.normalize_api_string(clients[0].dhcp6_pd_prefix_group),
                "pppoe-test-pd",
            )
        finally:
            self.vapi.dhcp6_pd_client_enable_disable(
                sw_if_index=pppox_sw_if_index, prefix_group="", enable=False
            )
            self.vapi.dhcp6_client_enable_disable(
                sw_if_index=pppox_sw_if_index, enable=False
            )
            # Enabling DHCPv6 clients takes an external ip6_link reference that
            # DHCPv6 disable does not release; drop it so recycled pppox0 starts clean.
            if_name = self.normalize_interface_name(
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if_index)[
                    0
                ].interface_name
            )
            for _ in range(4):
                if "IP6 disabled" in self.vapi.cli(f"show ip6 interface {if_name}"):
                    break
                self.vapi.sw_interface_ip6_enable_disable(
                    sw_if_index=pppox_sw_if_index, enable=False
                )

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.pg0.sw_if_index)
        self.assertEqual(clients[0].dhcp6_ia_na_enabled, 0)
        self.assertEqual(clients[0].dhcp6_pd_enabled, 0)

    def test_pppoe_interface_creation_bad_sw_if_index(self):
        """Reject interface creation with an invalid sw_if_index."""

        with self.assertRaises(UnexpectedApiReturnValueError) as ctx:
            self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=128,
                host_uniq=self.HOST_UNIQ,
            )

        self.assertEqual(ctx.exception.retval, self.INVALID_INTERFACE_RETVAL)

    def test_pppoe_interface_creation_not_ethernet(self):
        """Reject interface creation on a non-Ethernet interface."""

        with self.assertRaises(UnexpectedApiReturnValueError) as ctx:
            self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=0,
                host_uniq=self.HOST_UNIQ,
            )

        self.assertEqual(ctx.exception.retval, self.INVALID_INTERFACE_RETVAL)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 0)

    def test_pppoe_custom_ifname_overrides_pppox_default(self):
        """custom_ifname=wan0 renames the PPPoX virtual interface."""

        response = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            custom_ifname="wan0",
        )
        self.assertEqual(response.retval, 0)
        self.assertNotEqual(response.pppox_sw_if_index, self.ALL_INTERFACES)

        interface_dump = self.vapi.sw_interface_dump(
            sw_if_index=response.pppox_sw_if_index
        )
        self.assertEqual(len(interface_dump), 1)
        self.assertEqual(
            self.normalize_interface_name(interface_dump[0].interface_name),
            "wan0",
        )

        # Empty custom_ifname falls back to the default "pppoxN" formatting.
        response2 = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ + 1,
            custom_ifname="",
        )
        self.assertEqual(response2.retval, 0)
        interface_dump2 = self.vapi.sw_interface_dump(
            sw_if_index=response2.pppox_sw_if_index
        )
        self.assertTrue(
            self.normalize_interface_name(interface_dump2[0].interface_name).startswith(
                "pppox"
            )
        )

        self.delete_all_clients()

    def test_pppoe_custom_ifname_via_cli_name_option(self):
        """create pppoe client name ppp0 renames via CLI path."""

        output = self.vapi.cli(
            "create pppoe client %s host-uniq %u name ppp0"
            % (self.pg0.name, self.HOST_UNIQ)
        )
        # CLI success is silent; confirm by dumping state.
        del output

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)

        interface_dump = self.vapi.sw_interface_dump(
            sw_if_index=clients[0].pppox_sw_if_index
        )
        self.assertEqual(len(interface_dump), 1)
        self.assertEqual(
            self.normalize_interface_name(interface_dump[0].interface_name),
            "ppp0",
        )

        self.delete_all_clients()

    def test_pppoe_discover(self):
        """Setting auth starts PPPoE discovery and emits a PADI packet."""

        pppox_sw_if_index = self.add_client()
        self.vapi.cli(
            "set pppoe client 0 service-name %s" % self.SERVICE_NAME.decode("ascii")
        )

        self.pg0.enable_capture()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(
            self.normalize_api_string(clients[0].auth_user),
            self.AUTH_USERNAME,
        )
        self.assertEqual(
            self.normalize_api_string(clients[0].service_name),
            self.SERVICE_NAME.decode("ascii"),
        )

        packet = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        ethernet = packet.getlayer(Ether)
        self.assertIsNotNone(ethernet)
        self.assertEqual(ethernet.type, 0x8863)

        pppoed = packet.getlayer(PPPoED)
        self.assertIsNotNone(pppoed)
        self.assertEqual(pppoed.code, 0x09)
        self.assertEqual(pppoed.sessionid, 0)

        tags = packet.getlayer(PPPoED_Tags)
        self.assertIsNotNone(tags)

        found_host_uniq = False
        found_service_name = False
        for tag in tags.tag_list:
            if tag.tag_type == 0x0101:
                found_service_name = True
                self.assertEqual(tag.tag_value, self.SERVICE_NAME)
            if tag.tag_type == 0x0103:
                found_host_uniq = True
                self.assertEqual(int.from_bytes(tag.tag_value, "big"), self.HOST_UNIQ)

        self.assertTrue(found_host_uniq)
        self.assertTrue(found_service_name)

    def test_pppox_set_auth_accepts_full_length_credentials(self):
        """Allow full-length (string[256] max 255-char) username/password via the API."""

        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME_MAX,
            password=self.AUTH_PASSWORD_MAX,
        )
        self.assertEqual(response.retval, 0)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(
            self.normalize_api_string(clients[0].auth_user), self.AUTH_USERNAME_MAX
        )

    def test_pppoe_service_name_any_clears_tag(self):
        """Allow service-name any to reset back to zero-length Service-Name tag."""

        pppox_sw_if_index = self.add_client()
        self.vapi.cli(
            "set pppoe client 0 service-name %s" % self.SERVICE_NAME.decode("ascii")
        )
        self.vapi.cli("set pppoe client 0 service-name any")

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(self.normalize_api_string(clients[0].service_name), "")

        packet = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        tags = packet.getlayer(PPPoED_Tags)
        self.assertIsNotNone(tags)

        found_service_name = False
        for tag in tags.tag_list:
            if tag.tag_type == 0x0101:
                found_service_name = True
                self.assertEqual(tag.tag_value, b"")

        self.assertTrue(found_service_name)

    def test_pppoe_add_del_api_accepts_service_name(self):
        """Allow service-name to be configured through the add/del API."""

        pppox_sw_if_index = self.add_client(service_name=self.SERVICE_NAME)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(
            self.normalize_api_string(clients[0].service_name),
            self.SERVICE_NAME.decode("ascii"),
        )

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        packet = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        tags = packet.getlayer(PPPoED_Tags)
        self.assertIsNotNone(tags)

        found_service_name = False
        for tag in tags.tag_list:
            if tag.tag_type == 0x0101:
                found_service_name = True
                self.assertEqual(tag.tag_value, self.SERVICE_NAME)

        self.assertTrue(found_service_name)

    def test_pppoe_discovery_rejects_mismatched_service_name_pado(self):
        """Configured service-name must reject a PADO for a different service."""

        pppox_sw_if_index = self.add_client(service_name=self.SERVICE_NAME)

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    "02:00:00:00:00:28",
                    self.AC_NAME,
                    host_uniq=self.HOST_UNIQ,
                    service_name=b"other-service",
                )
            ]
        )
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(timeout=0.5, filter_out_fn=self.is_not_padr)

        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

    def test_pppoe_ac_name_setting_round_trip(self):
        """Allow ac-name to be configured and cleared back to <any>."""

        self.add_client()

        self.vapi.cli("set pppoe client 0 ac-name %s" % self.AC_NAME.decode("ascii"))
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(
            self.normalize_api_string(clients[0].configured_ac_name),
            self.AC_NAME.decode("ascii"),
        )

        self.vapi.cli("set pppoe client 0 ac-name any")
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(self.normalize_api_string(clients[0].configured_ac_name), "")

    def test_pppoe_add_del_api_accepts_ac_name_filter(self):
        """Allow ac-name filtering to be configured through the add/del API."""

        pppox_sw_if_index = self.add_client(
            configured_ac_name=self.AC_NAME.decode("ascii")
        )

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(
            self.normalize_api_string(clients[0].configured_ac_name),
            self.AC_NAME.decode("ascii"),
        )

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        bad_pado = self.make_pado("02:00:00:00:00:11", b"other-ac")
        good_pado = self.make_pado("02:00:00:00:00:22", self.AC_NAME)

        self.pg0.enable_capture()
        self.pg0.add_stream([bad_pado, good_pado])
        self.pg_start()

        packet = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(packet[Ether].dst.lower(), "02:00:00:00:00:22")

    def test_pppoe_set_cli_rejects_unknown_token_without_partial_apply(self):
        """Reject unknown set-CLI tokens instead of silently applying partial config."""

        self.add_client()

        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli("set pppoe client 0 use-peer-dnss add-default-route")

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].use_peer_dns, 0)
        self.assertEqual(clients[0].add_default_route4, 0)
        self.assertEqual(clients[0].add_default_route6, 0)

    def test_pppoe_set_cli_auth_starts_discovery_without_corrupting_state(self):
        """CLI auth configuration must safely sync to PPPoX and start discovery."""

        self.add_client()
        self.pg0.enable_capture()

        self.vapi.cli(
            "set pppoe client 0 username %s password %s"
            % (
                self.AUTH_USERNAME,
                self.AUTH_PASSWORD,
            )
        )

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(
            self.normalize_api_string(clients[0].auth_user),
            self.AUTH_USERNAME,
        )

        packet = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        pppoed = packet.getlayer(PPPoED)
        self.assertIsNotNone(pppoed)
        self.assertEqual(pppoed.code, 0x09)

    def test_pppoe_ac_name_filter_does_not_reuse_rejected_cookie(self):
        """Carry only the accepted AC-Cookie into PADR."""

        pppox_sw_if_index = self.add_client()
        self.vapi.cli("set pppoe client 0 ac-name %s" % self.AC_NAME.decode("ascii"))

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        bad_pado = self.make_pado(
            "02:00:00:00:00:11", b"other-ac", cookie=b"stale-cookie"
        )
        good_cookie = b"good-cookie"
        good_pado = self.make_pado(
            "02:00:00:00:00:22", self.AC_NAME, cookie=good_cookie
        )

        self.pg0.enable_capture()
        self.pg0.add_stream([bad_pado, good_pado])
        self.pg_start()

        packet = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        tags = packet.getlayer(PPPoED_Tags)
        self.assertIsNotNone(tags)
        self.assertEqual(packet[Ether].dst.lower(), "02:00:00:00:00:22")

        seen_cookie = None
        found_host_uniq = False
        for tag in tags.tag_list:
            if tag.tag_type == 0x0104:
                seen_cookie = tag.tag_value
            if tag.tag_type == 0x0103:
                found_host_uniq = True

        self.assertTrue(found_host_uniq)
        self.assertEqual(seen_cookie, good_cookie)

    def test_pppoe_duplicate_pado_does_not_clear_selected_cookie(self):
        """Late duplicate PADO must not wipe the selected AC-Cookie."""

        pppox_sw_if_index = self.add_client()
        self.vapi.cli("set pppoe client 0 ac-name %s" % self.AC_NAME.decode("ascii"))

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        good_cookie = b"good-cookie"
        good_pado = self.make_pado(
            "02:00:00:00:00:22", self.AC_NAME, cookie=good_cookie
        )

        self.pg0.enable_capture()
        self.pg0.add_stream([good_pado])
        self.pg_start()
        first_padr = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=self.is_not_padr
        )
        first_tags = first_padr.getlayer(PPPoED_Tags)
        self.assertIsNotNone(first_tags)

        first_cookie = None
        for tag in first_tags.tag_list:
            if tag.tag_type == 0x0104:
                first_cookie = tag.tag_value
        self.assertEqual(first_cookie, good_cookie)

        duplicate_pado = self.make_pado(
            "02:00:00:00:00:22", self.AC_NAME.decode("ascii")
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([duplicate_pado])
        self.pg_start()

        retransmitted_padr = self.pg0.wait_for_packet(
            timeout=12, filter_out_fn=self.is_not_padr
        )
        retransmitted_tags = retransmitted_padr.getlayer(PPPoED_Tags)
        self.assertIsNotNone(retransmitted_tags)

        retransmit_cookie = None
        for tag in retransmitted_tags.tag_list:
            if tag.tag_type == 0x0104:
                retransmit_cookie = tag.tag_value
        self.assertEqual(retransmit_cookie, good_cookie)

        # Immediately after the first scheduled retransmit, the next normal
        # PADR backoff window is >= 2.0s; injecting another duplicate PADO here
        # must not trigger an immediate extra burst PADR within 0.5s.
        self.pg0.enable_capture()
        self.pg0.add_stream([duplicate_pado])
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=0.5, filter_out_fn=self.is_not_padr)

    def test_pppoe_request_accepts_pads_without_cookie(self):
        """A PADS may omit the AC-Cookie the PADO offered (accel-ppp does)."""

        pppox_sw_if_index = self.add_client()

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        ac_mac = "02:00:00:00:00:22"
        session_id = 0x1234
        cookie = b"accel-ppp-cookie"

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, cookie=cookie)])
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        echoed = [
            tag.tag_value
            for tag in padr.getlayer(PPPoED_Tags).tag_list
            if tag.tag_type == 0x0104
        ]
        self.assertEqual(echoed, [cookie])

        # A PADS that carries a different cookie is still rejected.
        self.pg0.add_stream(
            [self.make_pads(ac_mac, session_id, self.AC_NAME, cookie=b"other-cookie")]
        )
        self.pg_start()
        self.sleep(0.5)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 2)
        self.assertEqual(clients[0].session_id, 0)

        # RFC 2516 does not require the AC to repeat the cookie in the PADS.
        self.pg0.add_stream([self.make_pads(ac_mac, session_id, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(session_id)

    def test_pppoe_request_ignores_pado_from_unselected_ac(self):
        """Ignore stray PADO from a different AC after REQUEST has started."""

        pppox_sw_if_index = self.add_client()
        self.vapi.cli("set pppoe client 0 ac-name %s" % self.AC_NAME.decode("ascii"))

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        good_cookie = b"good-cookie"
        good_pado = self.make_pado(
            "02:00:00:00:00:22", self.AC_NAME, cookie=good_cookie
        )

        self.pg0.enable_capture()
        self.pg0.add_stream([good_pado])
        self.pg_start()
        first_padr = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=self.is_not_padr
        )
        self.assertEqual(first_padr[Ether].dst.lower(), "02:00:00:00:00:22")

        counter = (
            "/err/pppoe-discovery-input/"
            "PADO in REQUEST from an AC that was not selected"
        )
        before = self.statistics.get_err_counter(counter)

        stray_pado = self.make_pado("02:00:00:00:00:11", b"other-ac")
        self.pg0.enable_capture()
        self.pg0.add_stream([stray_pado])
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(
                timeout=0.5,
                filter_out_fn=lambda pkt: self.is_not_padr(pkt)
                or pkt[Ether].dst.lower() == "02:00:00:00:00:22",
            )

        def _check_unselected_ac_counter():
            now = self.statistics.get_err_counter(counter)
            return now >= before + 1, now

        after = self.wait_for_condition(
            _check_unselected_ac_counter,
            "stray PADO bumps the unselected-AC error counter",
        )
        self.assertEqual(after, before + 1)

    def test_pppoe_request_ignores_pads_from_unselected_ac(self):
        """Ignore stray PADS from a different AC after REQUEST has started."""

        pppox_sw_if_index = self.add_client()
        self.vapi.cli("set pppoe client 0 ac-name %s" % self.AC_NAME.decode("ascii"))

        self.pg0.enable_capture()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        good_pado = self.make_pado("02:00:00:00:00:22", self.AC_NAME.decode("ascii"))

        self.pg0.enable_capture()
        self.pg0.add_stream([good_pado])
        self.pg_start()
        first_padr = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=self.is_not_padr
        )
        self.assertEqual(first_padr[Ether].dst.lower(), "02:00:00:00:00:22")

        stray_pads = self.make_pads("02:00:00:00:00:11", 0x1234, self.AC_NAME)
        self.pg0.add_stream([stray_pads])
        self.pg_start()

        self.sleep(0.5)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 2)
        self.assertEqual(clients[0].session_id, 0)

        retransmitted_padr = self.pg0.wait_for_packet(
            timeout=12, filter_out_fn=self.is_not_padr
        )
        self.assertEqual(retransmitted_padr[Ether].dst.lower(), "02:00:00:00:00:22")

    def test_pppoe_request_matches_hostuniqless_pads_by_selected_ac(self):
        """Host-Uniq-less PADS should still match the selected AC in REQUEST."""

        host_uniq_one = 0x11111111
        host_uniq_two = 0x22222222
        pppox_sw_if_index_one = self.add_client(host_uniq=host_uniq_one)
        pppox_sw_if_index_two = self.add_client(host_uniq=host_uniq_two)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        pado_one = self.make_pado(
            "02:00:00:00:00:21", b"ac-one", host_uniq=host_uniq_one
        )
        pado_two = self.make_pado(
            "02:00:00:00:00:22", b"ac-two", host_uniq=host_uniq_two
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([pado_one, pado_two])
        self.pg_start()

        padr_one = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        padr_two = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(
            {padr_one[Ether].dst.lower(), padr_two[Ether].dst.lower()},
            {"02:00:00:00:00:21", "02:00:00:00:00:22"},
        )

        self.pg0.add_stream(
            [self.make_pads("02:00:00:00:00:21", 0x1001, b"ac-one", host_uniq=None)]
        )
        self.pg_start()

        self.wait_for_client_state(host_uniq_one, 3, 0x1001)
        self.wait_for_client_state(host_uniq_two, 2, 0)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("match ac-mac", output)

    def test_pppoe_discovery_matches_hostuniqless_pado_by_ac_name_filter(self):
        """Host-Uniq-less PADO should still match the configured AC-Name filter."""

        host_uniq_one = 0x11111111
        host_uniq_two = 0x22222222
        pppox_sw_if_index_one = self.add_client(
            configured_ac_name=b"ac-one", host_uniq=host_uniq_one
        )
        pppox_sw_if_index_two = self.add_client(
            configured_ac_name=b"ac-two", host_uniq=host_uniq_two
        )

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:21", b"ac-one", host_uniq=None)]
        )
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), "02:00:00:00:00:21")

        self.wait_for_client_state(host_uniq_one, 2, 0)
        self.wait_for_client_state(host_uniq_two, 1, 0)

    def test_pppoe_discovery_matches_hostuniqless_pado_by_service_name(self):
        """Host-Uniq-less PADO should still honor configured service-name."""

        host_uniq_one = 0x77777771
        host_uniq_two = 0x77777772
        pppox_sw_if_index_one = self.add_client(
            service_name=b"internet-a", host_uniq=host_uniq_one
        )
        pppox_sw_if_index_two = self.add_client(
            service_name=b"internet-b", host_uniq=host_uniq_two
        )

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    "02:00:00:00:00:26",
                    self.AC_NAME,
                    host_uniq=None,
                    service_name=b"internet-b",
                )
            ]
        )
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), "02:00:00:00:00:26")

        self.wait_for_client_state(host_uniq_one, 1, 0)
        self.wait_for_client_state(host_uniq_two, 2, 0)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("match service-name", output)
        self.assertIn("service-name internet-b", output)

    def test_pppoe_discovery_service_name_match_does_not_override_ac_filter(self):
        """Service-name fallback must still respect explicit AC-Name constraints."""

        host_uniq_filtered = 0x77777781
        host_uniq_any = 0x77777782
        pppox_sw_if_index_filtered = self.add_client(
            configured_ac_name=b"ac-one",
            service_name=b"internet-b",
            host_uniq=host_uniq_filtered,
        )
        pppox_sw_if_index_any = self.add_client(host_uniq=host_uniq_any)

        for sw_if_index in (pppox_sw_if_index_filtered, pppox_sw_if_index_any):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    "02:00:00:00:00:29",
                    b"ac-two",
                    host_uniq=None,
                    service_name=b"internet-b",
                )
            ]
        )
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), "02:00:00:00:00:29")

        self.wait_for_client_state(host_uniq_filtered, 1, 0)
        self.wait_for_client_state(host_uniq_any, 2, 0)

    def test_pppoe_discovery_prefers_combined_ac_and_service_match(self):
        """Combined AC-name and service-name match should outrank AC-only candidates."""

        host_uniq_ac_only = 0x88888881
        host_uniq_combined = 0x88888882
        pppox_sw_if_index_ac_only = self.add_client(
            configured_ac_name=b"ac-one", host_uniq=host_uniq_ac_only
        )
        pppox_sw_if_index_combined = self.add_client(
            configured_ac_name=b"ac-one",
            service_name=b"internet-b",
            host_uniq=host_uniq_combined,
        )

        for sw_if_index in (pppox_sw_if_index_ac_only, pppox_sw_if_index_combined):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    "02:00:00:00:00:2c",
                    b"ac-one",
                    host_uniq=None,
                    service_name=b"internet-b",
                )
            ]
        )
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), "02:00:00:00:00:2c")

        self.wait_for_client_state(host_uniq_ac_only, 1, 0)
        self.wait_for_client_state(host_uniq_combined, 2, 0)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("match ac+service", output)

        events = self.dump_control_history(
            pppoeclient_index=1, orphan=False, max_events=1
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].code, 0x07)
        self.assertEqual(events[0].match_reason, 8)
        self.assertEqual(events[0].match_score, 4)
        self.assertEqual(
            self.normalize_api_string(events[0].service_name), "internet-b"
        )
        self.assertTrue(events[0].raw_tags_len > 0)

        filtered = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_min_match_score=True,
            min_match_score=4,
        )
        self.assertGreaterEqual(len(filtered), 1)
        self.assertTrue(all(e.match_score >= 4 for e in filtered))

        service_filtered = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_service_name=True,
            service_name="internet-b",
        )
        self.assertGreaterEqual(len(service_filtered), 1)
        self.assertTrue(
            all(
                self.normalize_api_string(e.service_name) == "internet-b"
                for e in service_filtered
            )
        )

        top_reason = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_top_match_reason=True,
            top_match_reason=8,
        )
        self.assertGreaterEqual(len(top_reason), 1)
        self.assertTrue(all(e.top_match_reason == 8 for e in top_reason))

        top_score = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_min_top_match_score=True,
            min_top_match_score=4,
        )
        self.assertGreaterEqual(len(top_score), 1)
        self.assertTrue(all(e.top_match_score >= 4 for e in top_score))

    def test_pppoe_discovery_hostuniqless_pado_scans_past_ambiguous_clients(self):
        """Host-Uniq-less PADO should still find a later AC-name-filter match."""

        host_uniq_one = 0x11111111
        host_uniq_two = 0x22222222
        host_uniq_three = 0x33333333
        pppox_sw_if_index_one = self.add_client(host_uniq=host_uniq_one)
        pppox_sw_if_index_two = self.add_client(host_uniq=host_uniq_two)
        pppox_sw_if_index_three = self.add_client(
            configured_ac_name=b"ac-three", host_uniq=host_uniq_three
        )

        for sw_if_index in (
            pppox_sw_if_index_one,
            pppox_sw_if_index_two,
            pppox_sw_if_index_three,
        ):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:23", b"ac-three", host_uniq=None)]
        )
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), "02:00:00:00:00:23")

        self.wait_for_client_state(host_uniq_one, 1, 0)
        self.wait_for_client_state(host_uniq_two, 1, 0)
        self.wait_for_client_state(host_uniq_three, 2, 0)

    def test_pppoe_discovery_hostuniqless_pado_prefers_single_any_client(self):
        """Host-Uniq-less PADO should fall back to a single <any> AC candidate."""

        host_uniq_any = 0x44444444
        host_uniq_filtered_one = 0x55555555
        host_uniq_filtered_two = 0x66666666
        pppox_sw_if_index_any = self.add_client(host_uniq=host_uniq_any)
        pppox_sw_if_index_filtered_one = self.add_client(
            configured_ac_name=b"ac-one", host_uniq=host_uniq_filtered_one
        )
        pppox_sw_if_index_filtered_two = self.add_client(
            configured_ac_name=b"ac-two", host_uniq=host_uniq_filtered_two
        )

        for sw_if_index in (
            pppox_sw_if_index_any,
            pppox_sw_if_index_filtered_one,
            pppox_sw_if_index_filtered_two,
        ):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:24", b"unlisted-ac", host_uniq=None)]
        )
        self.pg_start()

        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), "02:00:00:00:00:24")

        self.wait_for_client_state(host_uniq_any, 2, 0)
        self.wait_for_client_state(host_uniq_filtered_one, 1, 0)
        self.wait_for_client_state(host_uniq_filtered_two, 1, 0)

    def test_pppoe_discovery_hostuniqless_pado_ambiguous_match_stays_orphan(self):
        """Host-Uniq-less PADO must stay orphan when two <any> candidates tie."""

        host_uniq_one = 0x77777777
        host_uniq_two = 0x88888888
        pppox_sw_if_index_one = self.add_client(host_uniq=host_uniq_one)
        pppox_sw_if_index_two = self.add_client(host_uniq=host_uniq_two)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado("02:00:00:00:00:26", b"", host_uniq=None)])
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(timeout=0.5, filter_out_fn=self.is_not_padr)

        self.wait_for_client_state(host_uniq_one, 1, 0)
        self.wait_for_client_state(host_uniq_two, 1, 0)

        def _orphan_summary_ready():
            try:
                out = self.vapi.cli("show pppoe client summary orphan")
            except Exception:
                return False, ""
            return "orphan-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _orphan_summary_ready, "orphan-control-summary total 1"
        )
        self.assertIn("orphan-control-summary total 1", output)

    def test_pppoe_discovery_ignores_malformed_pado(self):
        """Malformed PADO tags must not advance discovery into REQUEST."""

        pppox_sw_if_index = self.add_client()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_malformed_pado("02:00:00:00:00:22")])
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(timeout=0.5, filter_out_fn=self.is_not_padr)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)
        self.assertEqual(clients[0].session_id, 0)

    def test_pppoe_discovery_ignores_generic_error_pado(self):
        """Generic-Error PADO must not advance discovery into REQUEST."""

        pppox_sw_if_index = self.add_client()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado_with_error(
                    "02:00:00:00:00:22", 0x0203, b"temporary-bas-error"
                )
            ]
        )
        self.pg_start()

        with self.assertRaises(CaptureTimeoutError):
            self.pg0.wait_for_packet(timeout=0.5, filter_out_fn=self.is_not_padr)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)
        self.assertEqual(clients[0].session_id, 0)

        error_events = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_has_error_tag=True,
            has_error_tag=True,
            filter_error_tag_type=True,
            error_tag_type=0x0203,
        )
        self.assertGreaterEqual(len(error_events), 1)
        self.assertTrue(all(e.error_tag_type == 0x0203 for e in error_events))

    def test_pppoe_request_ignores_malformed_pads(self):
        """Malformed PADS tags must not complete the REQUEST state."""

        pppox_sw_if_index = self.add_client()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:22", self.AC_NAME.decode("ascii"))]
        )
        self.pg_start()

        first_padr = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=self.is_not_padr
        )
        self.assertEqual(first_padr[Ether].dst.lower(), "02:00:00:00:00:22")

        self.pg0.add_stream([self.make_malformed_pads("02:00:00:00:00:22", 0x1234)])
        self.pg_start()

        self.sleep(0.5)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 2)
        self.assertEqual(clients[0].session_id, 0)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("recent-control", output)
        self.assertIn("PADS", output)
        self.assertIn("parse-error 1", output)

        events = self.dump_control_history(
            pppoeclient_index=0, orphan=False, parse_errors_only=True
        )
        self.assertGreaterEqual(len(events), 1)
        self.assertTrue(all(e.parse_error for e in events))
        self.assertTrue(any(e.code == 0x65 for e in events))

        orphan_events = self.dump_control_history(
            pppoeclient_index=0, orphan=True, parse_errors_only=True
        )
        self.assertEqual(len(orphan_events), 0)

    def test_pppoe_request_rejects_generic_error_pads(self):
        """Generic-Error PADS must return the client to DISCOVERY."""

        pppox_sw_if_index = self.add_client()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:22", self.AC_NAME.decode("ascii"))]
        )
        self.pg_start()

        first_padr = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=self.is_not_padr
        )
        self.assertEqual(first_padr[Ether].dst.lower(), "02:00:00:00:00:22")

        self.pg0.add_stream(
            [
                self.make_pads_with_error(
                    "02:00:00:00:00:22",
                    0x1234,
                    0x0203,
                    b"temporary-bas-error",
                )
            ]
        )
        self.pg_start()

        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

    def _bring_request_state(self, ac_mac="02:00:00:00:00:22"):
        pppox_sw_if_index = self.add_client()
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME.decode("ascii"))])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

    def test_pppoe_pads_zero_session_id_bumps_invalid_session_counter(self):
        """PADS carrying session-id 0 must bump the invalid-session-id error counter."""

        counter = (
            "/err/pppoe-discovery-input/" "PADS session-id is zero or reserved 0xffff"
        )
        before = self.statistics.get_err_counter(counter)

        self._bring_request_state()
        self.pg0.add_stream([self.make_pads("02:00:00:00:00:22", 0, self.AC_NAME)])
        self.pg_start()

        def _check_invalid_session_counter():
            now = self.statistics.get_err_counter(counter)
            return now >= before + 1, now

        after = self.wait_for_condition(
            _check_invalid_session_counter,
            "zero session-id PADS bumps the invalid-session counter",
        )
        self.assertEqual(after, before + 1)

    def test_pppoe_pads_duplicate_session_id_bumps_collision_counter(self):
        """A second client landing on an already-bound session id bumps the collision counter."""

        counter = (
            "/err/pppoe-discovery-input/"
            "PADS session-id already bound to another client"
        )
        before = self.statistics.get_err_counter(counter)

        # Client one lands on session 0x1234 with AC 02:00:00:00:00:22.
        self.establish_session()

        # Client two tries to reach the SAME (sw_if_index, ac_mac, session_id)
        # tuple — a pathological BAS handing out a duplicate session id.
        ac_mac = "02:00:00:00:00:22"
        second_pppox_sw_if_index = self.add_client(host_uniq=0x99999999)
        response = self.set_client_auth(
            sw_if_index=second_pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado(ac_mac, self.AC_NAME.decode("ascii"), host_uniq=0x99999999)]
        )
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac,
                    0x1234,
                    self.AC_NAME,
                    host_uniq=0x99999999,
                )
            ]
        )
        self.pg_start()

        def _check_collision_counter():
            now = self.statistics.get_err_counter(counter)
            return now >= before + 1, now

        after = self.wait_for_condition(
            _check_collision_counter,
            "duplicate session-id PADS bumps the collision counter",
        )
        self.assertEqual(after, before + 1)

    def test_pppoe_request_matches_hostuniqless_pads_by_cookie(self):
        """Host-Uniq-less PADS should use the selected AC cookie to disambiguate clients."""

        host_uniq_one = 0x11111111
        host_uniq_two = 0x22222222
        ac_mac = "02:00:00:00:00:22"
        cookie_one = b"cookie-one"
        cookie_two = b"cookie-two"

        pppox_sw_if_index_one = self.add_client(host_uniq=host_uniq_one)
        pppox_sw_if_index_two = self.add_client(host_uniq=host_uniq_two)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream(
            [
                self.make_pado(
                    ac_mac, self.AC_NAME, cookie=cookie_one, host_uniq=host_uniq_one
                ),
                self.make_pado(
                    ac_mac, self.AC_NAME, cookie=cookie_two, host_uniq=host_uniq_two
                ),
            ]
        )
        self.pg_start()

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac, 0x1002, self.AC_NAME, cookie=cookie_two, host_uniq=None
                )
            ]
        )
        self.pg_start()

        self.wait_for_client_state(host_uniq_one, 2, 0)
        self.wait_for_client_state(host_uniq_two, 3, 0x1002)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("match cookie", output)

    def test_pppoe_request_matches_hostuniqless_pads_by_service_name(self):
        """Host-Uniq-less PADS should still honor configured service-name."""

        host_uniq_one = 0x33333331
        host_uniq_two = 0x33333332
        ac_mac = "02:00:00:00:00:2a"
        pppox_sw_if_index_one = self.add_client(
            service_name=b"internet-a", host_uniq=host_uniq_one
        )
        pppox_sw_if_index_two = self.add_client(
            service_name=b"internet-b", host_uniq=host_uniq_two
        )

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream(
            [
                self.make_pado(
                    ac_mac,
                    self.AC_NAME,
                    host_uniq=host_uniq_one,
                    service_name=b"internet-a",
                ),
                self.make_pado(
                    ac_mac,
                    self.AC_NAME,
                    host_uniq=host_uniq_two,
                    service_name=b"internet-b",
                ),
            ]
        )
        self.pg_start()

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac,
                    0x2002,
                    self.AC_NAME,
                    host_uniq=None,
                    service_name=b"internet-b",
                )
            ]
        )
        self.pg_start()

        self.wait_for_client_state(host_uniq_one, 2, 0)
        self.wait_for_client_state(host_uniq_two, 3, 0x2002)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("match ac-mac+service", output)

    def test_pppoe_request_rejects_mismatched_service_name_pads(self):
        """Configured service-name must reject a PADS for a different service."""

        pppox_sw_if_index = self.add_client(service_name=self.SERVICE_NAME)
        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    "02:00:00:00:00:2b",
                    self.AC_NAME,
                    host_uniq=self.HOST_UNIQ,
                    service_name=self.SERVICE_NAME,
                )
            ]
        )
        self.pg_start()

        first_padr = self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=self.is_not_padr
        )
        self.assertEqual(first_padr[Ether].dst.lower(), "02:00:00:00:00:2b")

        self.pg0.add_stream(
            [
                self.make_pads(
                    "02:00:00:00:00:2b",
                    0x2345,
                    self.AC_NAME,
                    host_uniq=self.HOST_UNIQ,
                    service_name=b"other-service",
                )
            ]
        )
        self.pg_start()

        self.sleep(0.5)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 2)
        self.assertEqual(clients[0].session_id, 0)

    def test_pppoe_request_prefers_cookie_and_service_match(self):
        """Cookie+service should outrank plain AC-MAC matches in REQUEST fallback."""

        host_uniq_one = 0x99999991
        host_uniq_two = 0x99999992
        ac_mac = "02:00:00:00:00:2d"
        cookie_one = b"cookie-one"
        cookie_two = b"cookie-two"
        pppox_sw_if_index_one = self.add_client(
            service_name=b"internet-a", host_uniq=host_uniq_one
        )
        pppox_sw_if_index_two = self.add_client(
            service_name=b"internet-b", host_uniq=host_uniq_two
        )

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream(
            [
                self.make_pado(
                    ac_mac,
                    self.AC_NAME,
                    cookie=cookie_one,
                    host_uniq=host_uniq_one,
                    service_name=b"internet-a",
                ),
                self.make_pado(
                    ac_mac,
                    self.AC_NAME,
                    cookie=cookie_two,
                    host_uniq=host_uniq_two,
                    service_name=b"internet-b",
                ),
            ]
        )
        self.pg_start()

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac,
                    0x3456,
                    self.AC_NAME,
                    cookie=cookie_two,
                    host_uniq=None,
                    service_name=b"internet-b",
                )
            ]
        )
        self.pg_start()

        self.wait_for_client_state(host_uniq_one, 2, 0)
        self.wait_for_client_state(host_uniq_two, 3, 0x3456)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("match cookie+service", output)

        events = self.dump_control_history(
            pppoeclient_index=1, orphan=False, max_events=1
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].code, 0x65)
        self.assertEqual(events[0].match_reason, 11)
        self.assertEqual(events[0].match_score, 4)
        self.assertEqual(
            self.normalize_api_string(events[0].service_name), "internet-b"
        )
        self.assertTrue(events[0].raw_tags_len > 0)

        filtered = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_min_match_score=True,
            min_match_score=4,
        )
        self.assertGreaterEqual(len(filtered), 1)
        self.assertTrue(all(e.match_score >= 4 for e in filtered))

        service_filtered = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_service_name=True,
            service_name="internet-b",
        )
        self.assertGreaterEqual(len(service_filtered), 1)
        self.assertTrue(
            all(
                self.normalize_api_string(e.service_name) == "internet-b"
                for e in service_filtered
            )
        )

        top_reason = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_top_match_reason=True,
            top_match_reason=11,
        )
        self.assertGreaterEqual(len(top_reason), 1)
        self.assertTrue(all(e.top_match_reason == 11 for e in top_reason))

        top_score = self.dump_control_history(
            pppoeclient_index=1,
            orphan=False,
            filter_min_top_match_score=True,
            min_top_match_score=4,
        )
        self.assertGreaterEqual(len(top_score), 1)
        self.assertTrue(all(e.top_match_score >= 4 for e in top_score))

    def test_pppoe_debug_cli_reports_ppp_state(self):
        """Expose PPP state and stored config through a debug-oriented CLI."""

        self.add_client()

        self.vapi.cli(
            "set pppoe client 0 service-name %s" % self.SERVICE_NAME.decode("ascii")
        )

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("ppp phase", output)
        self.assertIn("stored-config", output)
        self.assertIn("service-name", output)

    def test_pppoe_debug_cli_reflects_dns_and_route_requests(self):
        """Reflect stored DNS/default-route intent into PPP debug runtime."""

        self.add_client()
        self.vapi.cli("set pppoe client 0 use-peer-dns add-default-route")

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("req-dns1 1", output)
        self.assertIn("req-dns2 1", output)
        self.assertIn("default-route4 1", output)

    def test_pppoe_debug_cli_reports_restart_reason_and_retry_window(self):
        """Expose reconnect reason/counter and next discovery timing after restart."""

        self.establish_session()

        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=1)
        self.assertEqual(response.retval, 0)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("last-disconnect admin", output)
        self.assertIn("reconnects 1", output)
        self.assertIn("next-discovery", output)

    def test_pppoe_restart_during_cooldown_is_idempotent(self):
        """Repeated restart during cooldown must not keep bumping reconnect count."""

        self.establish_session()

        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=1)
        self.assertEqual(response.retval, 0)
        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=1)
        self.assertEqual(response.retval, 0)

        output = self.vapi.cli("show pppoe client debug")
        self.assertIn("reconnects 1", output)

    def test_pppoe_auth_fail_backoff_grows_exponentially(self):
        """Each consecutive auth failure must widen the rediscovery cooldown."""

        self.establish_session()

        self.vapi.cli("test pppoe client inject-auth-fail 0")
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].consecutive_auth_failures, 1)
        self.assertEqual(clients[0].last_disconnect_reason, 5)

        self.vapi.cli("test pppoe client inject-auth-fail 0")
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].consecutive_auth_failures, 2)

        debug = self.vapi.cli("show pppoe client debug")
        self.assertIn("auth-failures 2", debug)
        self.assertIn("last-disconnect auth-fail", debug)

    def test_pppoe_backoff_show_and_clear_cli(self):
        """show/clear pppoe client backoff expose and reset counters."""

        # Reset jitter so cross-test contamination from the jitter case
        # can't shift this assertion's expected output.
        self.vapi.cli("set pppoe client backoff-jitter 0")

        self.establish_session()
        self.vapi.cli("test pppoe client inject-auth-fail 0")
        self.vapi.cli("test pppoe client inject-auth-fail 0")

        output = self.vapi.cli("show pppoe client backoff")
        self.assertIn("auth-backoff base 30s cap 300s jitter-permille 0", output)
        self.assertIn("client 0", output)
        self.assertIn("auth-failures 2", output)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].consecutive_auth_failures, 2)

        # Targeted clear brings the specific client back to 0.
        self.vapi.cli("clear pppoe client backoff 0")
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].consecutive_auth_failures, 0)

        # Accumulate again, then exercise the `all` form.
        self.vapi.cli("test pppoe client inject-auth-fail 0")
        self.vapi.cli("clear pppoe client backoff all")
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].consecutive_auth_failures, 0)

    def test_pppoe_backoff_jitter_fraction_is_configurable(self):
        """set pppoe client backoff-jitter updates the plugin-global fraction."""

        output = self.vapi.cli("set pppoe client backoff-jitter 0.1")
        self.assertIn("jitter-permille set to 100", output)

        backoff = self.vapi.cli("show pppoe client backoff")
        self.assertIn("jitter-permille 100", backoff)

        # Out-of-range rejected; previous value preserved.
        try:
            self.vapi.cli("set pppoe client backoff-jitter 0.9")
            self.fail("CLI should have rejected out-of-range fraction")
        except Exception as e:
            self.assertIn("must be in [0, 0.5]", str(e))
        backoff = self.vapi.cli("show pppoe client backoff")
        self.assertIn("jitter-permille 100", backoff)

        # Restore default so this case doesn't perturb sibling cooldown tests.
        self.vapi.cli("set pppoe client backoff-jitter 0")

    def test_pppoe_discovery_tag_length_overflow_is_rejected(self):
        """A PADO whose Service-Name tag length exceeds the PPPoE payload is rejected."""

        pppox_sw_if_index = self.add_client()
        self.pg0.enable_capture()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # Build a PADO whose PPPoE payload length matches the actual bytes on
        # the wire, carries a valid Host-Uniq (so it matches this client), and
        # follows it with a Service-Name TLV whose length (0xffff) overflows
        # the remaining PPPoE payload.
        ac_mac = "02:00:00:00:00:42"
        eth = Ether(src=ac_mac, dst=padi[Ether].src, type=0x8863)
        payload = (
            self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big"))
            + b"\x01\x01"
            + struct.pack("!H", 0xFFFF)
        )
        pppoe_and_bogus_tag = (
            b"\x11\x07\x00\x00" + struct.pack("!H", len(payload)) + payload
        )
        raw = bytes(eth) + pppoe_and_bogus_tag
        self.pg0.enable_capture()
        self.pg0.add_stream([Ether(raw)])
        self.pg_start()

        # Must stay in DISCOVERY without emitting PADR, and record parse_error.
        self.pg0.assert_nothing_captured(timeout=0.5, filter_out_fn=self.is_not_padr)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)
        self.assertEqual(clients[0].session_id, 0)

        def _has_parse_error():
            ev = self.dump_control_history(pppoeclient_index=0)
            return (
                any(
                    e.code == 0x07 and e.parse_error and e.disposition == 3 for e in ev
                ),
                ev,
            )

        events = self.wait_for_condition(
            _has_parse_error, "overflowing PADO TLV is recorded as parse_error"
        )
        self.assertTrue(
            any(e.code == 0x07 and e.parse_error and e.disposition == 3 for e in events)
        )

        # A subsequent well-formed PADO must still succeed cleanly.
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), ac_mac)

    def test_pppoe_debug_cli_reports_padt_reason(self):
        """Expose PADT-triggered reconnect reason through the debug CLI."""

        _, session_id, ac_mac = self.establish_session()

        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        def _check_padt_debug():
            try:
                out = self.vapi.cli("show pppoe client debug")
            except Exception:
                return False, ""
            return ("last-disconnect padt" in out and "reconnects 1" in out), out

        output = self.wait_for_condition(
            _check_padt_debug, "debug CLI reports the PADT disconnect reason"
        )
        self.assertIn("last-disconnect padt", output)
        self.assertIn("reconnects 1", output)

    def test_pppoe_debug_cli_reports_recent_control_packets(self):
        """Expose recent PADO/PADS/PADT history through the debug CLI."""

        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        pado = self.make_pado(
            "02:00:00:00:00:22", self.AC_NAME.decode("ascii"), cookie=b"good-cookie"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([pado])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        pads = self.make_pads(
            "02:00:00:00:00:22", 0x1234, self.AC_NAME, cookie=b"good-cookie"
        )
        self.pg0.add_stream([pads])
        self.pg_start()
        self.wait_for_client_session(0x1234)

        self.pg0.add_stream([self.make_padt("02:00:00:00:00:22", 0x1234)])
        self.pg_start()

        def _check_recent_debug():
            try:
                out = self.vapi.cli("show pppoe client debug")
            except Exception:
                return False, ""
            return (
                "recent-control-summary total 3" in out
                and "recent-control-summary codes pado 1 pads 1 padt 1" in out
            ), out

        output = self.wait_for_condition(
            _check_recent_debug, "debug CLI shows recent-control total 3"
        )
        self.assertIn("recent-control-summary total 3", output)
        self.assertIn("recent-control-summary codes pado 1 pads 1 padt 1", output)
        self.assertIn(
            "recent-control-summary max match-score 0 candidates 1 top-score 0 top-count 1",
            output,
        )
        self.assertIn("recent-control", output)
        self.assertIn("PADO", output)
        self.assertIn("PADS", output)
        self.assertIn("PADT", output)
        self.assertIn("disposition accepted", output)
        self.assertIn("cookie-len 11", output)
        self.assertIn("ac-name my-ac", output)
        self.assertIn("raw-tags", output)

    def test_pppoe_debug_cli_can_focus_single_client(self):
        """Allow the debug CLI to target one client without printing unrelated sections."""

        _, session_id, ac_mac = self.establish_session()
        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        def _check_focused_debug():
            try:
                out = self.vapi.cli("show pppoe client debug 0")
            except Exception:
                return False, ""
            return "recent-control-summary total 3" in out, out

        output = self.wait_for_condition(
            _check_focused_debug, "focused debug CLI shows recent-control total 3"
        )
        self.assertIn("recent-control-summary total 3", output)
        self.assertIn("recent-control", output)
        self.assertIn("PADO", output)
        self.assertIn("PADT", output)
        self.assertNotIn("orphan-control", output)

    def test_pppoe_debug_cli_can_filter_history_output(self):
        """Allow the debug CLI to filter embedded control-history output."""

        _, session_id, ac_mac = self.establish_session()
        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        def _padt_recorded():
            try:
                out = self.vapi.cli("show pppoe client summary 0")
            except Exception:
                return False, ""
            return "recent-control-summary total 3" in out, out

        self.wait_for_condition(_padt_recorded, "PADT recorded in control history")

        output = self.vapi.cli("show pppoe client debug 0 code pads")
        self.assertIn("recent-control-summary total 1", output)
        self.assertIn("PADS", output)
        self.assertNotIn("PADO", output)
        self.assertNotIn("PADT", output)

    def test_pppoe_summary_cli_reports_recent_control_summary(self):
        """Expose control-history summary without verbose event details."""

        _, session_id, ac_mac = self.establish_session()
        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        def _check_summary_cli():
            try:
                out = self.vapi.cli("show pppoe client summary")
            except Exception:
                return False, ""
            return (
                "recent-control-summary total 3" in out
                and "recent-control-summary codes pado 1 pads 1 padt 1" in out
            ), out

        output = self.wait_for_condition(
            _check_summary_cli, "summary CLI shows recent-control total 3"
        )
        self.assertIn("recent-control-summary total 3", output)
        self.assertIn("recent-control-summary codes pado 1 pads 1 padt 1", output)
        self.assertIn(
            "recent-control-summary max match-score 0 candidates 1 top-score 0 top-count 1",
            output,
        )
        # The verbose event body dumps raw tag hex prefixed by four spaces; the
        # summary keeps a `raw-tags <count>` field, so narrow the negative match
        # to the verbose marker rather than the bare field name.
        self.assertNotIn("    raw-tags ", output)
        self.assertNotIn("cookie-len 11", output)

        pads_only = self.vapi.cli("show pppoe client summary 0 code pads")
        self.assertIn("recent-control-summary total 1", pads_only)
        self.assertIn("recent-control-summary codes pado 0 pads 1 padt 0", pads_only)

    def test_pppoe_history_cli_reports_recent_control_history(self):
        """Expose control-history summary plus event detail without full debug output."""

        _, session_id, ac_mac = self.establish_session()
        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        def _check_history_cli():
            try:
                out = self.vapi.cli("show pppoe client history 0")
            except Exception:
                return False, ""
            return "recent-control-summary total 3" in out, out

        output = self.wait_for_condition(
            _check_history_cli, "history CLI shows recent-control total 3"
        )
        self.assertIn("recent-control-summary total 3", output)
        self.assertIn("recent-control", output)
        self.assertIn("PADO", output)
        self.assertIn("PADS", output)
        self.assertIn("PADT", output)
        self.assertIn("raw-tags", output)
        self.assertNotIn("source-mac policy", output)
        self.assertNotIn("ppp debug-runtime", output)

        latest_only = self.vapi.cli("show pppoe client history 0 max-events 1")
        self.assertIn("recent-control-summary total 1", latest_only)
        self.assertIn("PADT", latest_only)
        self.assertNotIn("PADO", latest_only)
        self.assertNotIn("PADS", latest_only)

    def test_pppoe_history_cli_can_filter_parse_errors(self):
        """Allow the history CLI to focus only on parse-error events."""

        self.pg0.enable_capture()
        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream([self.make_malformed_pado("02:00:00:00:00:22")])
        self.pg_start()

        def _check_parse_error_history():
            try:
                out = self.vapi.cli("show pppoe client history 0 parse-errors-only")
            except Exception:
                return False, ""
            return "recent-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _check_parse_error_history,
            "history CLI shows parse-error event",
        )
        self.assertIn("recent-control-summary total 1", output)
        self.assertIn("PADO", output)
        self.assertIn("parse-error 1", output)
        self.assertNotIn("PADS", output)

    def test_pppoe_history_cli_can_filter_by_disposition(self):
        """Allow the history CLI to focus on a specific event disposition."""

        self.pg0.enable_capture()
        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream([self.make_malformed_pado("02:00:00:00:00:22")])
        self.pg_start()

        def _check_disposition_error():
            try:
                out = self.vapi.cli("show pppoe client history 0 disposition error")
            except Exception:
                return False, ""
            return "recent-control-summary total 1" in out, out

        errors = self.wait_for_condition(
            _check_disposition_error,
            "history CLI shows disposition error event",
        )
        self.assertIn("recent-control-summary total 1", errors)
        self.assertIn("disposition error", errors)
        self.assertNotIn("disposition accepted", errors)

        accepted = self.vapi.cli("show pppoe client history 0 disposition accepted")
        self.assertIn("recent-control-summary <empty>", accepted)
        self.assertNotIn("disposition error", accepted)

    def test_pppoe_summary_cli_can_filter_by_match_reason(self):
        """Allow the summary CLI to focus on a specific match reason."""

        _, session_id, ac_mac = self.establish_session()
        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        # PADO + PADS match via host-uniq; PADT matches via session id.
        def _check_host_uniq_filter():
            try:
                out = self.vapi.cli(
                    "show pppoe client summary 0 match-reason host-uniq"
                )
            except Exception:
                return False, ""
            return "recent-control-summary total 2" in out, out

        host_uniq_only = self.wait_for_condition(
            _check_host_uniq_filter, "summary host-uniq filter shows total 2"
        )
        self.assertIn("recent-control-summary total 2", host_uniq_only)

        def _check_session_filter():
            try:
                out = self.vapi.cli("show pppoe client summary 0 match-reason session")
            except Exception:
                return False, ""
            return "recent-control-summary total 1" in out, out

        session_only = self.wait_for_condition(
            _check_session_filter, "summary session filter shows total 1"
        )
        self.assertIn("recent-control-summary total 1", session_only)

        none_only = self.vapi.cli("show pppoe client summary 0 match-reason none")
        self.assertIn("recent-control-summary <empty>", none_only)

    def test_pppoe_control_history_dump_api_reports_recent_packets(self):
        """Expose recent control history through the dump API."""

        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        pado = self.make_pado(
            "02:00:00:00:00:22",
            self.AC_NAME,
            cookie=b"good-cookie",
            service_name=b"svc",
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([pado])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        pads = self.make_pads(
            "02:00:00:00:00:22", 0x1234, self.AC_NAME, cookie=b"good-cookie"
        )
        self.pg0.add_stream([pads])
        self.pg_start()
        self.wait_for_client_session(0x1234)

        self.pg0.add_stream([self.make_padt("02:00:00:00:00:22", 0x1234)])
        self.pg_start()

        def _check_recent_events():
            ev = self.vapi.pppoeclient_control_history_dump(
                pppoeclient_index=0, orphan=False
            )
            codes = [e.code for e in ev]
            return (
                len(ev) >= 3 and 0x07 in codes and 0x65 in codes and 0xA7 in codes
            ), ev

        events = self.wait_for_condition(
            _check_recent_events,
            "control history dump reports PADO/PADS/PADT events",
        )
        self.assertGreaterEqual(len(events), 3)
        self.assertTrue(all(e.age_msec >= 0 for e in events))
        self.assertIn(0x07, [e.code for e in events])
        self.assertIn(0x65, [e.code for e in events])
        self.assertIn(0xA7, [e.code for e in events])
        self.assertTrue(
            any(
                e.code == 0x07
                and e.client_state == 1
                and e.disposition == 1
                and e.match_reason == 1
                and e.match_score == 0
                for e in events
            )
        )
        self.assertTrue(
            any(
                e.code == 0x65 and e.client_state == 2 and e.disposition == 1
                for e in events
            )
        )
        self.assertTrue(
            any(
                e.code == 0xA7
                and e.client_state == 3
                and e.disposition == 1
                and e.match_reason == 7
                and e.match_score == 0
                for e in events
            )
        )
        self.assertTrue(
            any(self.normalize_api_string(e.ac_name) == "my-ac" for e in events)
        )
        self.assertTrue(any(e.cookie_len == 11 for e in events))
        self.assertTrue(
            any(
                bytes(e.cookie_value[: e.cookie_value_len]) == b"good-cookie"
                and e.cookie_value_truncated is False
                for e in events
            )
        )
        with_cookie = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_has_cookie=True,
            has_cookie=True,
        )
        self.assertGreaterEqual(len(with_cookie), 1)
        self.assertTrue(all(e.cookie_len > 0 for e in with_cookie))

        cookie_len_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_cookie_len=True,
            cookie_len=11,
        )
        self.assertGreaterEqual(len(cookie_len_filtered), 1)
        self.assertTrue(all(e.cookie_len == 11 for e in cookie_len_filtered))

        wrong_cookie_len = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_cookie_len=True,
            cookie_len=12,
        )
        self.assertEqual(len(wrong_cookie_len), 0)

        cookie_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_cookie_value=True,
            cookie_value_len=len(b"good-cookie"),
            cookie_value=b"good-cookie",
        )
        self.assertGreaterEqual(len(cookie_filtered), 1)
        self.assertTrue(
            all(
                bytes(e.cookie_value[: e.cookie_value_len]) == b"good-cookie"
                for e in cookie_filtered
            )
        )

        wrong_cookie = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_cookie_value=True,
            cookie_value_len=len(b"bad-cookie"),
            cookie_value=b"bad-cookie",
        )
        self.assertEqual(len(wrong_cookie), 0)

        with_names_and_tags = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_has_service_name=True,
            has_service_name=True,
            filter_has_ac_name=True,
            has_ac_name=True,
            filter_has_raw_tags=True,
            has_raw_tags=True,
        )
        self.assertGreaterEqual(len(with_names_and_tags), 1)
        self.assertTrue(
            all(self.normalize_api_string(e.ac_name) for e in with_names_and_tags)
        )
        self.assertTrue(all(e.raw_tags_len > 0 for e in with_names_and_tags))

        pado_events = self.dump_control_history(
            pppoeclient_index=0, orphan=False, filter_code=True, code=0x07
        )
        self.assertGreaterEqual(len(pado_events), 1)
        raw_tags_len = pado_events[0].raw_tags_len

        raw_tags_len_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_code=True,
            code=0x07,
            filter_raw_tags_len=True,
            raw_tags_len=raw_tags_len,
        )
        self.assertGreaterEqual(len(raw_tags_len_filtered), 1)
        self.assertTrue(
            all(e.raw_tags_len == raw_tags_len for e in raw_tags_len_filtered)
        )

        wrong_raw_tags_len = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_code=True,
            code=0x07,
            filter_raw_tags_len=True,
            raw_tags_len=raw_tags_len + 1,
        )
        self.assertEqual(len(wrong_raw_tags_len), 0)

        ac_name_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_ac_name=True,
            ac_name="my-ac",
        )
        self.assertGreaterEqual(len(ac_name_filtered), 1)
        self.assertTrue(
            all(
                self.normalize_api_string(e.ac_name) == "my-ac"
                for e in ac_name_filtered
            )
        )

        wrong_ac_name = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_ac_name=True,
            ac_name="wrong-ac",
        )
        self.assertEqual(len(wrong_ac_name), 0)
        self.assertTrue(all(e.service_name_truncated is False for e in events))
        self.assertTrue(all(e.ac_name_truncated is False for e in events))
        self.assertTrue(any(e.raw_tags_len > 0 for e in events))
        self.assertTrue(
            any(
                e.code == 0x07
                and e.candidate_count == 1
                and e.top_match_count == 1
                and e.top_match_reason == 1
                and e.top_match_score == 0
                for e in events
            )
        )
        self.assertTrue(
            any(
                e.code == 0xA7
                and e.candidate_count == 1
                and e.top_match_count == 1
                and e.top_match_reason == 7
                and e.top_match_score == 0
                for e in events
            )
        )

        def _check_latest_event():
            latest = self.dump_control_history(
                pppoeclient_index=0, orphan=False, max_events=1
            )
            return len(latest) == 1 and latest[0].code == 0xA7, latest

        latest = self.wait_for_condition(
            _check_latest_event, "latest control history event is the PADT"
        )
        self.assertEqual(len(latest), 1)
        self.assertEqual(latest[0].code, 0xA7)

        def _check_latest_two_events():
            latest_two = self.dump_control_history(
                pppoeclient_index=0, orphan=False, max_events=2
            )
            return (
                len(latest_two) == 2 and [e.code for e in latest_two] == [0x65, 0xA7]
            ), latest_two

        latest_two = self.wait_for_condition(
            _check_latest_two_events, "latest two events order as PADS then PADT"
        )
        self.assertEqual(len(latest_two), 2)
        self.assertEqual([e.code for e in latest_two], [0x65, 0xA7])

        def _check_full_summary():
            summary = self.summarize_control_history(pppoeclient_index=0, orphan=False)
            return (
                summary.matched_events == 3
                and summary.pado_count == 1
                and summary.pads_count == 1
                and summary.padt_count == 1
            ), summary

        summary = self.wait_for_condition(
            _check_full_summary, "control history summary reports 3 matched events"
        )
        self.assertEqual(summary.matched_events, 3)
        self.assertEqual(summary.pado_count, 1)
        self.assertEqual(summary.pads_count, 1)
        self.assertEqual(summary.padt_count, 1)
        self.assertEqual(summary.accepted_count, 3)
        self.assertEqual(summary.ignored_count, 0)
        self.assertEqual(summary.error_count, 0)
        self.assertEqual(summary.orphan_count, 0)
        self.assertEqual(summary.discovery_state_count, 1)
        self.assertEqual(summary.request_state_count, 1)
        self.assertEqual(summary.session_state_count, 1)
        self.assertEqual(summary.unknown_state_count, 0)
        self.assertEqual(summary.parse_error_count, 0)
        self.assertEqual(summary.host_uniq_present_count, 2)
        self.assertEqual(summary.cookie_present_count, 2)
        self.assertEqual(summary.service_name_count, 1)
        self.assertEqual(summary.ac_name_count, 2)
        self.assertEqual(summary.raw_tags_count, 2)
        self.assertEqual(summary.error_tag_count, 0)
        self.assertEqual(summary.service_name_truncated_count, 0)
        self.assertEqual(summary.ac_name_truncated_count, 0)
        self.assertEqual(summary.cookie_value_truncated_count, 0)
        self.assertEqual(summary.raw_tags_truncated_count, 0)
        self.assertEqual(summary.match_none_count, 0)
        self.assertEqual(summary.match_host_uniq_count, 2)
        self.assertEqual(summary.match_session_count, 1)
        self.assertEqual(summary.match_ac_name_count, 0)
        self.assertEqual(summary.match_service_name_count, 0)
        self.assertEqual(summary.match_any_count, 0)
        self.assertEqual(summary.match_cookie_count, 0)
        self.assertEqual(summary.match_unique_count, 0)
        self.assertEqual(summary.match_ac_and_service_count, 0)
        self.assertEqual(summary.match_ac_mac_count, 0)
        self.assertEqual(summary.match_ac_mac_and_service_count, 0)
        self.assertEqual(summary.match_cookie_and_service_count, 0)
        self.assertEqual(summary.top_match_none_count, 0)
        self.assertEqual(summary.top_match_host_uniq_count, 2)
        self.assertEqual(summary.top_match_session_count, 1)
        self.assertEqual(summary.top_match_ac_name_count, 0)
        self.assertEqual(summary.top_match_service_name_count, 0)
        self.assertEqual(summary.top_match_any_count, 0)
        self.assertEqual(summary.top_match_cookie_count, 0)
        self.assertEqual(summary.top_match_unique_count, 0)
        self.assertEqual(summary.top_match_ac_and_service_count, 0)
        self.assertEqual(summary.top_match_ac_mac_count, 0)
        self.assertEqual(summary.top_match_ac_mac_and_service_count, 0)
        self.assertEqual(summary.top_match_cookie_and_service_count, 0)
        self.assertEqual(summary.ambiguous_events_count, 0)
        self.assertEqual(summary.max_match_score, 0)
        self.assertEqual(summary.max_candidate_count, 1)
        self.assertEqual(summary.max_top_match_score, 0)
        self.assertEqual(summary.max_top_match_count, 1)
        self.assertGreaterEqual(summary.max_age_msec, summary.min_age_msec)

        latest_summary = self.summarize_control_history(
            pppoeclient_index=0, orphan=False, max_events=2
        )
        self.assertEqual(latest_summary.matched_events, 2)
        self.assertEqual(latest_summary.pado_count, 0)
        self.assertEqual(latest_summary.pads_count, 1)
        self.assertEqual(latest_summary.padt_count, 1)
        self.assertEqual(latest_summary.cookie_present_count, 1)
        self.assertEqual(latest_summary.ac_name_count, 1)
        self.assertEqual(latest_summary.raw_tags_count, 1)
        self.assertEqual(latest_summary.match_host_uniq_count, 1)
        self.assertEqual(latest_summary.match_session_count, 1)
        self.assertEqual(latest_summary.top_match_host_uniq_count, 1)
        self.assertEqual(latest_summary.top_match_session_count, 1)
        self.assertEqual(latest_summary.ambiguous_events_count, 0)
        self.assertEqual(latest_summary.max_match_score, 0)
        self.assertEqual(latest_summary.max_candidate_count, 1)
        self.assertEqual(latest_summary.max_top_match_score, 0)
        self.assertEqual(latest_summary.max_top_match_count, 1)

        recent = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_max_age_msec=True,
            max_age_msec=60000,
        )
        self.assertGreaterEqual(len(recent), 1)

        filtered_pads = self.dump_control_history(
            pppoeclient_index=0, orphan=False, filter_code=True, code=0x65
        )
        self.assertGreaterEqual(len(filtered_pads), 1)
        self.assertTrue(all(e.code == 0x65 for e in filtered_pads))

        peer_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_peer_mac=True,
            peer_mac="02:00:00:00:00:22",
        )
        self.assertEqual(len(peer_filtered), len(events))

        sw_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_sw_if_index=True,
            sw_if_index=self.pg0.sw_if_index,
        )
        self.assertEqual(len(sw_filtered), len(events))

        wrong_sw = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_sw_if_index=True,
            sw_if_index=self.pg0.sw_if_index + 100,
        )
        self.assertEqual(len(wrong_sw), 0)

        wrong_peer = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_peer_mac=True,
            peer_mac="02:00:00:00:00:99",
        )
        self.assertEqual(len(wrong_peer), 0)

        session_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_session_id=True,
            session_id=0x1234,
        )
        self.assertGreaterEqual(len(session_filtered), 2)
        self.assertTrue(all(e.session_id == 0x1234 for e in session_filtered))
        self.assertTrue(all(e.code in (0x65, 0xA7) for e in session_filtered))

        wrong_session = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_session_id=True,
            session_id=0x4321,
        )
        self.assertEqual(len(wrong_session), 0)

        request_events = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_client_state=True,
            client_state=2,
        )
        self.assertGreaterEqual(len(request_events), 1)
        self.assertTrue(all(e.client_state == 2 for e in request_events))
        self.assertTrue(all(e.code == 0x65 for e in request_events))

        session_events = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_client_state=True,
            client_state=3,
        )
        self.assertGreaterEqual(len(session_events), 1)
        self.assertTrue(all(e.client_state == 3 for e in session_events))
        self.assertTrue(all(e.code == 0xA7 for e in session_events))

        request_summary = self.summarize_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_client_state=True,
            client_state=2,
        )
        self.assertEqual(request_summary.matched_events, len(request_events))
        self.assertEqual(request_summary.pado_count, 0)
        self.assertEqual(request_summary.pads_count, len(request_events))
        self.assertEqual(request_summary.padt_count, 0)
        self.assertEqual(request_summary.request_state_count, len(request_events))

        orphan_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_top_match_reason=True,
            top_match_reason=4,
        )
        orphan_summary = self.summarize_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_top_match_reason=True,
            top_match_reason=4,
        )
        self.assertEqual(orphan_summary.matched_events, len(orphan_filtered))

        accepted = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_disposition=True,
            disposition=1,
        )
        self.assertGreaterEqual(len(accepted), 1)
        self.assertTrue(all(e.disposition == 1 for e in accepted))

        with_hostuniq = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_host_uniq_present=True,
            host_uniq_present=True,
        )
        self.assertGreaterEqual(len(with_hostuniq), 1)
        self.assertTrue(all(e.host_uniq_present is True for e in with_hostuniq))

        non_parse_errors = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_parse_error=True,
            parse_error=False,
        )
        self.assertGreaterEqual(len(non_parse_errors), 1)
        self.assertTrue(all(e.parse_error is False for e in non_parse_errors))

        exact_hostuniq = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_host_uniq=True,
            host_uniq=self.HOST_UNIQ,
        )
        self.assertGreaterEqual(len(exact_hostuniq), 1)
        self.assertTrue(all(e.host_uniq == self.HOST_UNIQ for e in exact_hostuniq))

        wrong_hostuniq = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_host_uniq=True,
            host_uniq=0xDEADBEEF,
        )
        self.assertEqual(len(wrong_hostuniq), 0)

        scored = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_min_match_score=True,
            min_match_score=1,
        )
        self.assertEqual(len(scored), 0)

        self.sleep(0.05)
        older = self.dump_control_history(
            pppoeclient_index=0, orphan=False, filter_min_age_msec=True, min_age_msec=1
        )
        self.assertGreaterEqual(len(older), 1)

        stale = self.dump_control_history(
            pppoeclient_index=0, orphan=False, filter_max_age_msec=True, max_age_msec=1
        )
        self.assertEqual(len(stale), 0)

        output = self.vapi.cli("clear pppoe client history 0")
        self.assertIn("Cleared PPPoE control history for client 0", output)
        cleared = self.vapi.pppoeclient_control_history_dump(
            pppoeclient_index=0, orphan=False
        )
        self.assertEqual(len(cleared), 0)

    def test_pppoe_control_history_dump_api_filters_truncated_fields(self):
        """Expose truncation flags through control-history filters."""

        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        long_service = b"s" * 80
        long_ac_name = b"a" * 80
        long_cookie = b"c" * 96

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    "02:00:00:00:00:2d",
                    long_ac_name,
                    cookie=long_cookie,
                    service_name=long_service,
                )
            ]
        )
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        events = self.dump_control_history(
            pppoeclient_index=0, orphan=False, max_events=1
        )
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].service_name_truncated)
        self.assertTrue(events[0].ac_name_truncated)
        self.assertTrue(events[0].cookie_value_truncated)
        self.assertTrue(events[0].raw_tags_truncated)

        service_truncated = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_service_name_truncated=True,
            service_name_truncated=True,
        )
        self.assertGreaterEqual(len(service_truncated), 1)
        self.assertTrue(all(e.service_name_truncated for e in service_truncated))

        ac_truncated = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_ac_name_truncated=True,
            ac_name_truncated=True,
        )
        self.assertGreaterEqual(len(ac_truncated), 1)
        self.assertTrue(all(e.ac_name_truncated for e in ac_truncated))

        cookie_truncated = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_cookie_value_truncated=True,
            cookie_value_truncated=True,
        )
        self.assertGreaterEqual(len(cookie_truncated), 1)
        self.assertTrue(all(e.cookie_value_truncated for e in cookie_truncated))

        raw_tags_truncated = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_raw_tags_truncated=True,
            raw_tags_truncated=True,
        )
        self.assertGreaterEqual(len(raw_tags_truncated), 1)
        self.assertTrue(all(e.raw_tags_truncated for e in raw_tags_truncated))

        no_service_trunc = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_service_name_truncated=True,
            service_name_truncated=False,
        )
        self.assertEqual(len(no_service_trunc), 0)

    def test_pppoe_debug_cli_reports_parse_error_in_recent_control(self):
        """Expose malformed discovery packets through recent-control debug history."""

        pppox_sw_if_index = self.add_client()

        response = self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream([self.make_malformed_pado("02:00:00:00:00:22")])
        self.pg_start()

        def _check_debug_parse_error():
            try:
                out = self.vapi.cli("show pppoe client debug")
            except Exception:
                return False, ""
            return "recent-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _check_debug_parse_error,
            "debug CLI shows malformed PADO in recent control history",
        )
        self.assertIn("recent-control-summary total 1", output)
        self.assertIn("recent-control", output)
        self.assertIn("PADO", output)
        self.assertIn("client-state discovery", output)
        self.assertIn("host-uniq %u" % self.HOST_UNIQ, output)
        self.assertIn("disposition error", output)
        self.assertIn("parse-error 1", output)
        self.assertIn("raw-tags", output)

        events = self.dump_control_history(
            pppoeclient_index=0, orphan=False, parse_errors_only=True
        )
        self.assertGreaterEqual(len(events), 1)
        self.assertTrue(all(e.parse_error for e in events))
        self.assertTrue(all(e.disposition == 3 for e in events))
        self.assertTrue(all(e.code == 0x07 for e in events))

        exact_errors = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_parse_error=True,
            parse_error=True,
        )
        self.assertGreaterEqual(len(exact_errors), 1)
        self.assertTrue(all(e.parse_error is True for e in exact_errors))

        errors = self.dump_control_history(
            pppoeclient_index=0,
            orphan=False,
            filter_disposition=True,
            disposition=3,
        )
        self.assertGreaterEqual(len(errors), 1)
        self.assertTrue(all(e.disposition == 3 for e in errors))

    def test_pppoe_debug_cli_reports_orphan_control_packets(self):
        """Expose unmatched discovery/control packets through orphan-control history."""

        pppox_sw_if_index_one = self.add_client(host_uniq=0x11111111)
        pppox_sw_if_index_two = self.add_client(host_uniq=0x22222222)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:25", b"orphan-ac", host_uniq=None)]
        )
        self.pg_start()

        def _check_orphan_debug():
            try:
                out = self.vapi.cli("show pppoe client debug")
            except Exception:
                return False, ""
            return "orphan-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _check_orphan_debug, "debug CLI shows orphan-control total 1"
        )
        self.assertIn("orphan-control-summary total 1", output)
        self.assertIn(
            "orphan-control-summary fields host-uniq 0 cookie 0 service-name 0 ac-name 1 raw-tags 1 error-tag 0",
            output,
        )
        self.assertIn(
            "orphan-control-summary max match-score 0 candidates 2 top-score 1 top-count 2",
            output,
        )
        self.assertIn("orphan-control", output)
        self.assertIn("PADO", output)
        self.assertIn("disposition orphan", output)
        self.assertIn("sw-if-index %u" % self.pg0.sw_if_index, output)
        self.assertIn("host-uniq <none>", output)
        self.assertIn("ac-name orphan-ac", output)
        self.assertIn("candidates 2", output)
        self.assertIn("top any x2 score 1", output)

    def test_pppoe_debug_cli_can_focus_orphan_history(self):
        """Allow the debug CLI to print only orphan control history."""

        pppox_sw_if_index_one = self.add_client(host_uniq=0x11111111)
        pppox_sw_if_index_two = self.add_client(host_uniq=0x22222222)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:25", b"orphan-ac", host_uniq=None)]
        )
        self.pg_start()

        def _check_focused_orphan_debug():
            try:
                out = self.vapi.cli("show pppoe client debug orphan")
            except Exception:
                return False, ""
            return "orphan-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _check_focused_orphan_debug, "focused orphan debug CLI shows total 1"
        )
        self.assertIn("orphan-control-summary total 1", output)
        self.assertIn("orphan-control", output)
        self.assertIn("PADO", output)
        self.assertNotIn("source-mac policy", output)

    def test_pppoe_summary_cli_reports_orphan_control_summary(self):
        """Expose orphan control-history summary without verbose orphan details."""

        pppox_sw_if_index_one = self.add_client(host_uniq=0x11111111)
        pppox_sw_if_index_two = self.add_client(host_uniq=0x22222222)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:25", b"orphan-ac", host_uniq=None)]
        )
        self.pg_start()

        def _check_orphan_summary_cli():
            try:
                out = self.vapi.cli("show pppoe client summary orphan")
            except Exception:
                return False, ""
            return "orphan-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _check_orphan_summary_cli, "orphan summary CLI shows total 1"
        )
        self.assertIn("orphan-control-summary total 1", output)
        self.assertIn(
            "orphan-control-summary fields host-uniq 0 cookie 0 service-name 0 ac-name 1 raw-tags 1 error-tag 0",
            output,
        )
        self.assertIn(
            "orphan-control-summary max match-score 0 candidates 2 top-score 1 top-count 2",
            output,
        )
        # Summary mode surfaces `raw-tags <count>` in the fields line; the
        # verbose body emits `    raw-tags <hex>` with a four-space prefix, so
        # assert only the verbose marker is absent.
        self.assertNotIn("    raw-tags ", output)

    def test_pppoe_history_cli_reports_orphan_control_history(self):
        """Expose orphan control-history summary plus event detail without full client debug."""

        pppox_sw_if_index_one = self.add_client(host_uniq=0x11111111)
        pppox_sw_if_index_two = self.add_client(host_uniq=0x22222222)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:25", b"orphan-ac", host_uniq=None)]
        )
        self.pg_start()

        def _check_orphan_history_cli():
            try:
                out = self.vapi.cli("show pppoe client history orphan")
            except Exception:
                return False, ""
            return "orphan-control-summary total 1" in out, out

        output = self.wait_for_condition(
            _check_orphan_history_cli, "orphan history CLI shows total 1"
        )
        self.assertIn("orphan-control-summary total 1", output)
        self.assertIn("orphan-control", output)
        self.assertIn("PADO", output)
        self.assertIn("raw-tags", output)
        self.assertNotIn("source-mac policy", output)

    def test_pppoe_control_history_dump_api_reports_orphan_packets(self):
        """Expose orphan control history through the dump API."""

        pppox_sw_if_index_one = self.add_client(host_uniq=0x11111111)
        pppox_sw_if_index_two = self.add_client(host_uniq=0x22222222)

        for sw_if_index in (pppox_sw_if_index_one, pppox_sw_if_index_two):
            response = self.set_client_auth(
                sw_if_index=sw_if_index,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:00:25", b"orphan-ac", host_uniq=None)]
        )
        self.pg_start()

        def _check_orphan_dump():
            ev = self.vapi.pppoeclient_control_history_dump(
                pppoeclient_index=0, orphan=True
            )
            if len(ev) < 1:
                return False, ev
            last = ev[-1]
            ok = (
                last.orphan == True
                and last.sw_if_index == self.pg0.sw_if_index
                and last.code == 0x07
                and last.client_state == 0
                and last.disposition == 4
                and last.match_reason == 0
                and last.match_score == 0
                and last.candidate_count == 2
                and last.top_match_count == 2
                and last.top_match_reason == 4
                and last.top_match_score == 1
                and self.normalize_api_string(last.ac_name) == "orphan-ac"
                and last.raw_tags_len > 0
            )
            return ok, ev

        events = self.wait_for_condition(
            _check_orphan_dump, "orphan control history dump reports the orphan PADO"
        )
        self.assertGreaterEqual(len(events), 1)
        self.assertEqual(events[-1].orphan, True)
        self.assertGreaterEqual(events[-1].age_msec, 0)
        self.assertEqual(events[-1].sw_if_index, self.pg0.sw_if_index)
        self.assertEqual(events[-1].code, 0x07)
        self.assertEqual(events[-1].client_state, 0)
        self.assertEqual(events[-1].disposition, 4)
        self.assertEqual(events[-1].match_reason, 0)
        self.assertEqual(events[-1].match_score, 0)
        self.assertEqual(events[-1].candidate_count, 2)
        self.assertEqual(events[-1].top_match_count, 2)
        self.assertEqual(events[-1].top_match_reason, 4)
        self.assertEqual(events[-1].top_match_score, 1)
        self.assertEqual(self.normalize_api_string(events[-1].ac_name), "orphan-ac")
        self.assertTrue(events[-1].raw_tags_len > 0)

        latest = self.dump_control_history(
            pppoeclient_index=0, orphan=True, max_events=1
        )
        self.assertEqual(len(latest), 1)
        self.assertEqual(latest[0].code, 0x07)

        summary = self.summarize_control_history(pppoeclient_index=0, orphan=True)
        self.assertGreaterEqual(summary.matched_events, 1)
        self.assertEqual(summary.pado_count, summary.matched_events)
        self.assertEqual(summary.pads_count, 0)
        self.assertEqual(summary.padt_count, 0)
        self.assertEqual(summary.orphan_count, summary.matched_events)
        self.assertEqual(summary.unknown_state_count, summary.matched_events)
        self.assertEqual(summary.parse_error_count, 0)
        self.assertEqual(summary.host_uniq_present_count, 0)
        self.assertEqual(summary.cookie_present_count, 0)
        self.assertEqual(summary.service_name_count, 0)
        self.assertEqual(summary.ac_name_count, summary.matched_events)
        self.assertEqual(summary.raw_tags_count, summary.matched_events)
        self.assertEqual(summary.error_tag_count, 0)
        self.assertEqual(summary.service_name_truncated_count, 0)
        self.assertEqual(summary.ac_name_truncated_count, 0)
        self.assertEqual(summary.cookie_value_truncated_count, 0)
        self.assertEqual(summary.raw_tags_truncated_count, 0)
        self.assertEqual(summary.match_none_count, summary.matched_events)
        self.assertEqual(summary.match_host_uniq_count, 0)
        self.assertEqual(summary.match_session_count, 0)
        self.assertEqual(summary.match_ac_name_count, 0)
        self.assertEqual(summary.match_service_name_count, 0)
        self.assertEqual(summary.match_any_count, 0)
        self.assertEqual(summary.match_cookie_count, 0)
        self.assertEqual(summary.match_unique_count, 0)
        self.assertEqual(summary.match_ac_and_service_count, 0)
        self.assertEqual(summary.match_ac_mac_count, 0)
        self.assertEqual(summary.match_ac_mac_and_service_count, 0)
        self.assertEqual(summary.match_cookie_and_service_count, 0)
        self.assertEqual(summary.top_match_none_count, 0)
        self.assertEqual(summary.top_match_host_uniq_count, 0)
        self.assertEqual(summary.top_match_session_count, 0)
        self.assertEqual(summary.top_match_ac_name_count, 0)
        self.assertEqual(summary.top_match_service_name_count, 0)
        self.assertEqual(summary.top_match_any_count, summary.matched_events)
        self.assertEqual(summary.top_match_cookie_count, 0)
        self.assertEqual(summary.top_match_unique_count, 0)
        self.assertEqual(summary.top_match_ac_and_service_count, 0)
        self.assertEqual(summary.top_match_ac_mac_count, 0)
        self.assertEqual(summary.top_match_ac_mac_and_service_count, 0)
        self.assertEqual(summary.top_match_cookie_and_service_count, 0)
        self.assertEqual(summary.ambiguous_events_count, summary.matched_events)
        self.assertEqual(summary.max_match_score, 0)
        self.assertEqual(summary.max_candidate_count, 2)
        self.assertEqual(summary.max_top_match_score, 1)
        self.assertEqual(summary.max_top_match_count, 2)
        self.assertGreaterEqual(summary.max_age_msec, summary.min_age_msec)

        orphan_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_top_match_reason=True,
            top_match_reason=4,
        )
        orphan_summary = self.summarize_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_top_match_reason=True,
            top_match_reason=4,
        )
        self.assertEqual(orphan_summary.matched_events, len(orphan_filtered))

        recent = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_max_age_msec=True,
            max_age_msec=60000,
        )
        self.assertGreaterEqual(len(recent), 1)

        filtered = self.dump_control_history(
            pppoeclient_index=0, orphan=True, filter_match_reason=True, match_reason=0
        )
        self.assertGreaterEqual(len(filtered), 1)
        self.assertTrue(all(e.match_reason == 0 for e in filtered))

        unknown_state = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_client_state=True,
            client_state=0,
        )
        self.assertGreaterEqual(len(unknown_state), 1)
        self.assertTrue(all(e.client_state == 0 for e in unknown_state))

        empty_cookie = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_cookie_value=True,
            cookie_value_len=0,
            cookie_value=b"",
        )
        self.assertGreaterEqual(len(empty_cookie), 1)
        self.assertTrue(all(e.cookie_value_len == 0 for e in empty_cookie))

        zero_cookie_len = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_cookie_len=True,
            cookie_len=0,
        )
        self.assertGreaterEqual(len(zero_cookie_len), 1)
        self.assertTrue(all(e.cookie_len == 0 for e in zero_cookie_len))

        peer_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_peer_mac=True,
            peer_mac="02:00:00:00:00:25",
        )
        self.assertGreaterEqual(len(peer_filtered), 1)
        self.assertTrue(all(e.code == 0x07 for e in peer_filtered))

        sw_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_sw_if_index=True,
            sw_if_index=self.pg0.sw_if_index,
        )
        self.assertGreaterEqual(len(sw_filtered), 1)
        self.assertTrue(all(e.sw_if_index == self.pg0.sw_if_index for e in sw_filtered))

        wrong_sw = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_sw_if_index=True,
            sw_if_index=self.pg0.sw_if_index + 100,
        )
        self.assertEqual(len(wrong_sw), 0)

        wrong_peer = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_peer_mac=True,
            peer_mac="02:00:00:00:00:26",
        )
        self.assertEqual(len(wrong_peer), 0)

        session_zero = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_session_id=True,
            session_id=0,
        )
        self.assertGreaterEqual(len(session_zero), 1)
        self.assertTrue(all(e.session_id == 0 for e in session_zero))

        orphan_only = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_disposition=True,
            disposition=4,
        )
        self.assertGreaterEqual(len(orphan_only), 1)
        self.assertTrue(all(e.disposition == 4 for e in orphan_only))

        without_hostuniq = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_host_uniq_present=True,
            host_uniq_present=False,
        )
        self.assertGreaterEqual(len(without_hostuniq), 1)
        self.assertTrue(all(e.host_uniq_present is False for e in without_hostuniq))

        zero_hostuniq = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_host_uniq=True,
            host_uniq=0,
        )
        self.assertGreaterEqual(len(zero_hostuniq), 1)
        self.assertTrue(all(e.host_uniq == 0 for e in zero_hostuniq))

        wrong_hostuniq = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_host_uniq=True,
            host_uniq=0xDEADBEEF,
        )
        self.assertEqual(len(wrong_hostuniq), 0)
        with_names_and_tags = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_has_service_name=True,
            has_service_name=False,
            filter_has_ac_name=True,
            has_ac_name=True,
            filter_has_raw_tags=True,
            has_raw_tags=True,
        )
        self.assertGreaterEqual(len(with_names_and_tags), 1)
        self.assertTrue(
            all(self.normalize_api_string(e.ac_name) for e in with_names_and_tags)
        )
        self.assertTrue(all(e.raw_tags_len > 0 for e in with_names_and_tags))

        raw_tags_len_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_raw_tags_len=True,
            raw_tags_len=events[-1].raw_tags_len,
        )
        self.assertGreaterEqual(len(raw_tags_len_filtered), 1)
        self.assertTrue(
            all(
                e.raw_tags_len == events[-1].raw_tags_len for e in raw_tags_len_filtered
            )
        )

        ac_name_filtered = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_ac_name=True,
            ac_name="orphan-ac",
        )
        self.assertGreaterEqual(len(ac_name_filtered), 1)
        self.assertTrue(
            all(
                self.normalize_api_string(e.ac_name) == "orphan-ac"
                for e in ac_name_filtered
            )
        )

        wrong_ac_name = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_ac_name=True,
            ac_name="wrong-ac",
        )
        self.assertEqual(len(wrong_ac_name), 0)

        ambiguous = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_min_candidate_count=True,
            min_candidate_count=2,
        )
        self.assertGreaterEqual(len(ambiguous), 1)
        self.assertTrue(all(e.candidate_count >= 2 for e in ambiguous))

        top_reason = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_top_match_reason=True,
            top_match_reason=4,
        )
        self.assertGreaterEqual(len(top_reason), 1)
        self.assertTrue(all(e.top_match_reason == 4 for e in top_reason))

        top_score = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_min_top_match_score=True,
            min_top_match_score=1,
        )
        self.assertGreaterEqual(len(top_score), 1)
        self.assertTrue(all(e.top_match_score >= 1 for e in top_score))

        top_count = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_min_top_match_count=True,
            min_top_match_count=2,
        )
        self.assertGreaterEqual(len(top_count), 1)
        self.assertTrue(all(e.top_match_count >= 2 for e in top_count))

        scored = self.dump_control_history(
            pppoeclient_index=0,
            orphan=True,
            filter_min_match_score=True,
            min_match_score=1,
        )
        self.assertEqual(len(scored), 0)

        self.sleep(0.05)
        older = self.dump_control_history(
            pppoeclient_index=0, orphan=True, filter_min_age_msec=True, min_age_msec=1
        )
        self.assertGreaterEqual(len(older), 1)

        stale = self.dump_control_history(
            pppoeclient_index=0, orphan=True, filter_max_age_msec=True, max_age_msec=1
        )
        self.assertEqual(len(stale), 0)

        output = self.vapi.cli("clear pppoe client history orphan")
        self.assertIn("Cleared PPPoE orphan control history", output)
        cleared = self.vapi.pppoeclient_control_history_dump(
            pppoeclient_index=0, orphan=True
        )
        self.assertEqual(len(cleared), 0)

    def test_pppoe_set_options_api(self):
        """Set and verify client options via the set_options API."""

        self.add_client()

        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            username="testuser",
            password="testpass",
            set_use_peer_dns=True,
            use_peer_dns=True,
            set_add_default_route4=True,
            add_default_route4=True,
            set_add_default_route6=True,
            add_default_route6=False,
            mtu=1492,
            mru=1492,
        )

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(self.normalize_api_string(clients[0].auth_user), "testuser")
        self.assertEqual(clients[0].use_peer_dns, True)
        self.assertEqual(clients[0].add_default_route4, True)
        self.assertEqual(clients[0].add_default_route6, False)
        self.assertEqual(clients[0].mtu, 1492)
        self.assertEqual(clients[0].mru, 1492)

    def test_pppoe_set_options_api_can_unset_flags(self):
        """Verify that set_options can clear previously set flags."""

        self.add_client()

        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            username="u",
            password="p",
            set_use_peer_dns=True,
            use_peer_dns=True,
            set_add_default_route4=True,
            add_default_route4=True,
            set_add_default_route6=True,
            add_default_route6=True,
        )
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].use_peer_dns, True)
        self.assertEqual(clients[0].add_default_route4, True)
        self.assertEqual(clients[0].add_default_route6, True)

        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_use_peer_dns=True,
            use_peer_dns=False,
            set_add_default_route4=True,
            add_default_route4=False,
            set_add_default_route6=True,
            add_default_route6=False,
        )
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].use_peer_dns, False)
        self.assertEqual(clients[0].add_default_route4, False)
        self.assertEqual(clients[0].add_default_route6, False)

    def test_pppoe_set_options_api_preserves_untouched_flags(self):
        """set_options without set_* sentinels must not clobber existing flags."""

        self.add_client()
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_use_peer_dns=True,
            use_peer_dns=True,
            set_add_default_route4=True,
            add_default_route4=True,
            set_add_default_route6=True,
            add_default_route6=True,
        )

        # Patch only one field; the other two must survive untouched even
        # though the wire value of add_default_route6 is implicitly False.
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_add_default_route4=True,
            add_default_route4=False,
        )
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].use_peer_dns, True)
        self.assertEqual(clients[0].add_default_route4, False)
        self.assertEqual(clients[0].add_default_route6, True)

    def test_pppoe_set_options_api_sets_ac_name_and_service_filters(self):
        """Set and clear ac_name_filter / service_name via set_options."""

        self.add_client()

        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            configured_ac_name=self.AC_NAME.decode("ascii"),
            service_name=self.SERVICE_NAME.decode("ascii"),
        )
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(
            self.normalize_api_string(clients[0].configured_ac_name),
            self.AC_NAME.decode("ascii"),
        )
        self.assertEqual(
            self.normalize_api_string(clients[0].service_name),
            self.SERVICE_NAME.decode("ascii"),
        )

        # Empty strings without clear_* must preserve the filters.
        self.vapi.pppoeclient_set_options(pppoeclient_index=0)
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(
            self.normalize_api_string(clients[0].configured_ac_name),
            self.AC_NAME.decode("ascii"),
        )
        self.assertEqual(
            self.normalize_api_string(clients[0].service_name),
            self.SERVICE_NAME.decode("ascii"),
        )

        # clear_* wins even if a value is also supplied.
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            clear_ac_name=True,
            configured_ac_name="ignored",
            clear_service_name=True,
            service_name="ignored",
        )
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(self.normalize_api_string(clients[0].configured_ac_name), "")
        self.assertEqual(self.normalize_api_string(clients[0].service_name), "")

    def test_pppoe_set_options_api_rejects_invalid_index(self):
        """Reject set_options for a non-existent client."""

        self.add_client()
        with self.assertRaises(UnexpectedApiReturnValueError) as exc:
            self.vapi.pppoeclient_set_options(
                pppoeclient_index=99,
                username="u",
                password="p",
            )
        self.assertEqual(exc.exception.retval, self.NO_SUCH_ENTRY_RETVAL)

    def test_pppoe_set_options_api_invalid_value_leaves_state_unchanged(self):
        """A rejected numeric option must not partially apply credentials."""

        self.add_client()
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            username="keepme",
            password="keeppass",
            mtu=1492,
            mru=1492,
            timeout=30,
        )

        with self.assertRaises(UnexpectedApiReturnValueError) as exc:
            self.vapi.pppoeclient_set_options(
                pppoeclient_index=0,
                username="newuser",
                password="newpass",
                mtu=100,
            )
        self.assertEqual(exc.exception.retval, self.INVALID_VALUE_RETVAL)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(self.normalize_api_string(clients[0].auth_user), "keepme")
        self.assertEqual(clients[0].mtu, 1492)
        self.assertEqual(clients[0].mru, 1492)
        self.assertEqual(clients[0].timeout, 30)

        with self.assertRaises(UnexpectedApiReturnValueError) as exc:
            self.vapi.pppoeclient_set_options(
                pppoeclient_index=0,
                username="another",
                timeout=90000,
            )
        self.assertEqual(exc.exception.retval, self.INVALID_VALUE_RETVAL)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(self.normalize_api_string(clients[0].auth_user), "keepme")
        self.assertEqual(clients[0].timeout, 30)

    def test_pppoe_set_options_api_applies_mru_to_lcp(self):
        """set_options mru must reach LCP wantoptions before the session opens."""

        pppox_sw_if_index = self.add_client()
        self.vapi.pppoeclient_set_options(pppoeclient_index=0, mru=1400)

        self.establish_session(pppox_sw_if_index=pppox_sw_if_index)
        _, _, options = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_option, _ = self.split_ppp_option(options, self.CI_MRU)
        self.assertTrue(mru_option, "client LCP Configure-Request has no MRU option")
        self.assertEqual(struct.unpack("!H", mru_option[2:4])[0], 1400)

    def test_pppoe_session_action_restart(self):
        """Restart a client session via the session_action API."""

        pppox_sw_if_index = self.add_client()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )

        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=1)
        self.assertEqual(response.retval, 0)

    def test_pppoe_session_action_restart_waits_before_rediscovery(self):
        """Restart should not emit a new PADI immediately after tearing down."""

        self.establish_session()

        self.vapi.pppoeclient_set_options(pppoeclient_index=0, rediscovery_cooldown=4)
        self.pg0.enable_capture()
        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=1)
        self.assertEqual(response.retval, 0)

        self.pg0.assert_nothing_captured(timeout=0.5, filter_out_fn=self.is_not_padi)
        packet = self.pg0.wait_for_packet(timeout=8, filter_out_fn=self.is_not_padi)
        self.assertEqual(packet[PPPoED].code, 0x09)

    def test_pppoe_session_action_stop(self):
        """Stop a client session via the session_action API."""

        pppox_sw_if_index = self.add_client()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )

        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=2)
        self.assertEqual(response.retval, 0)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)

    def test_pppoe_session_action_rejects_invalid_index(self):
        """Reject session_action for a non-existent client."""

        self.add_client()
        with self.assertRaises(UnexpectedApiReturnValueError) as exc:
            self.vapi.pppoeclient_session_action(pppoeclient_index=99, action=1)
        self.assertEqual(exc.exception.retval, self.NO_SUCH_ENTRY_RETVAL)

    def test_pppoe_stop_ignores_late_pado_until_open(self):
        """A stopped client ignores PADO; open clears the stop and redials."""

        ac_mac = "02:00:00:00:00:22"
        pppox_sw_if_index = self.add_client()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )

        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=2)
        self.assertEqual(response.retval, 0)

        # A PADO that would normally move DISCOVERY -> REQUEST must be ignored.
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=2, filter_out_fn=self.is_not_padr)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].client_state, 1)

        # OPEN clears the stop and the client must accept a PADO again.
        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=3)
        self.assertEqual(response.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.assertEqual(padr[Ether].dst.lower(), ac_mac)

    def test_pppoe_ipv6cp_reopens_after_admin_restart(self):
        """IPv6CP must come up again after an admin session restart.

        Regression: ipv6cp_open() short-circuits while the sticky
        ipv6cp_is_open flag is set.  The admin restart path tears the
        session down without lowering PPP, so ipv6cp_init() must clear the
        per-session flags or the second session stays CLOSED.
        """

        ac_mac = "02:00:00:00:00:22"
        session_id = 0x1234
        pppox_sw_if_index = self.add_client()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )

        self.pg0.enable_capture()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, session_id, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(session_id)

        self.negotiate_lcp(ac_mac, session_id)
        self.negotiate_ipv6cp(ac_mac, session_id)
        self.assert_ipv6cp_opened()

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        client_index = clients[0].pppoeclient_index

        # RESTART tears the session down without lowering PPP and reuses the
        # same pppox unit, which is the path that used to leave the sticky
        # ipv6cp_is_open flag behind.
        self.pg0.enable_capture()
        response = self.vapi.pppoeclient_session_action(
            pppoeclient_index=client_index, action=1
        )
        self.assertEqual(response.retval, 0)
        self.vapi.cli("clear pppoe client backoff %u immediate" % client_index)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        new_session_id = 0x5678
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, new_session_id, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(new_session_id)

        self.negotiate_lcp(ac_mac, new_session_id)
        self.negotiate_ipv6cp(ac_mac, new_session_id)
        self.assert_ipv6cp_opened()

    def test_pppoe_ipcp_does_not_negotiate_vj_compression(self):
        """IPCP must neither offer nor accept VJ header compression."""

        _, session_id, ac_mac = self.establish_session()
        self.negotiate_lcp(ac_mac, session_id)

        _, _, options = self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)
        vj_option, _ = self.split_ppp_option(options, self.CI_COMPRESSTYPE)
        self.assertEqual(vj_option, b"", "client offered VJ compression")

        # A peer Configure-Request carrying a VJ option must be rejected:
        # the data path cannot decapsulate PPP protocol 0x002d.
        vj_option = struct.pack(
            "!BBHBB", self.CI_COMPRESSTYPE, 6, self.VJ_PROTOCOL, 15, 1
        )
        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_IPCP,
            self.PPP_CONFREQ,
            0x62,
            vj_option,
        )
        _, _, reject_options = self.wait_for_ppp_control(
            self.PPP_IPCP, self.PPP_CONFREJ, ident=0x62
        )
        self.assertIn(vj_option, reject_options)

    def test_pppoe_session_action_rejects_invalid_action(self):
        """Reject session_action with an invalid action value."""

        self.add_client()
        with self.assertRaises(UnexpectedApiReturnValueError) as exc:
            self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=0)
        self.assertEqual(exc.exception.retval, self.INVALID_VALUE_RETVAL)

    def test_pppoe_restart_cli(self):
        """Restart a client via CLI."""

        pppox_sw_if_index = self.add_client()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )

        output = self.vapi.cli("pppoe client restart 0")
        self.assertIn("restarted", output)

    def test_pppoe_stop_cli(self):
        """Stop a client via CLI."""

        pppox_sw_if_index = self.add_client()
        self.set_client_auth(
            sw_if_index=pppox_sw_if_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )

        output = self.vapi.cli("pppoe client stop 0")
        self.assertIn("stopped", output)

    def test_pppoe_padt_waits_before_rediscovery(self):
        """PADT-triggered rediscovery should respect a cool-down window."""

        _, session_id, ac_mac = self.establish_session()

        self.vapi.pppoeclient_set_options(pppoeclient_index=0, rediscovery_cooldown=4)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
        self.pg_start()

        self.pg0.assert_nothing_captured(timeout=0.5, filter_out_fn=self.is_not_padi)
        packet = self.pg0.wait_for_packet(timeout=8, filter_out_fn=self.is_not_padi)
        self.assertEqual(packet[PPPoED].code, 0x09)

    def test_pppoe_double_delete(self):
        """Second delete of the same client returns NO_SUCH_ENTRY."""

        self.add_client()
        self.remove_client()

        with self.assertRaises(UnexpectedApiReturnValueError) as exc:
            self.vapi.pppoeclient_add_del(
                is_add=False,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=self.HOST_UNIQ,
            )
        self.assertEqual(exc.exception.retval, self.NO_SUCH_ENTRY_RETVAL)

    def negotiate_ipcp(
        self,
        ac_mac,
        session_id,
        client_ip="10.20.30.2",
        peer_ip="10.20.30.1",
        our_ident=0x71,
        vlan=None,
    ):
        while True:
            _, ident, options = self.wait_for_ppp_control(
                self.PPP_IPCP, self.PPP_CONFREQ
            )
            ip_opt, rest = self.split_ppp_option(options, self.CI_IP_ADDR)
            if ip_opt and ip_opt[2:6] == socket.inet_aton(client_ip) and not rest:
                self.send_ppp_control(
                    ac_mac,
                    session_id,
                    self.PPP_IPCP,
                    self.PPP_CONFACK,
                    ident,
                    options,
                    vlan=vlan,
                )
                break
            if rest:
                self.send_ppp_control(
                    ac_mac,
                    session_id,
                    self.PPP_IPCP,
                    self.PPP_CONFREJ,
                    ident,
                    rest,
                    vlan=vlan,
                )
            elif ip_opt:
                nak_opt = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(
                    client_ip
                )
                self.send_ppp_control(
                    ac_mac,
                    session_id,
                    self.PPP_IPCP,
                    self.PPP_CONFNAK,
                    ident,
                    nak_opt,
                    vlan=vlan,
                )

        peer_opts = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(peer_ip)
        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_IPCP,
            self.PPP_CONFREQ,
            our_ident,
            peer_opts,
            vlan=vlan,
        )
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFACK, ident=our_ident)

    def negotiate_lcp_and_chap_md5(
        self,
        ac_mac,
        session_id,
        username,
        password,
        our_mru=1492,
        our_ident=0x31,
        chap_ident=0x44,
        vlan=None,
    ):
        while True:
            _, ident, options = self.wait_for_ppp_control(
                self.PPP_LCP, self.PPP_CONFREQ
            )
            auth, rest = self.split_ppp_option(options, self.CI_AUTHTYPE)
            if not auth:
                break
            self.send_ppp_control(
                ac_mac,
                session_id,
                self.PPP_LCP,
                self.PPP_CONFREJ,
                ident,
                auth,
                vlan=vlan,
            )

        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_LCP,
            self.PPP_CONFACK,
            ident,
            rest,
            vlan=vlan,
        )
        # Offer MRU + CHAP-MD5 (protocol 0xC223, alg 5)
        our_opts = struct.pack("!BBH", self.CI_MRU, 4, our_mru) + struct.pack(
            "!BBHB", self.CI_AUTHTYPE, 5, self.PPP_CHAP, 5
        )
        self.send_ppp_control(
            ac_mac,
            session_id,
            self.PPP_LCP,
            self.PPP_CONFREQ,
            our_ident,
            our_opts,
            vlan=vlan,
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=our_ident)

        challenge = b"\x11" * 16
        chal_payload = (
            struct.pack("!BBH", 1, chap_ident, 4 + 1 + len(challenge) + 6)
            + bytes([len(challenge)])
            + challenge
            + b"bas-ac"
        )
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac_mac, session_id, self.PPP_CHAP, chal_payload, vlan=vlan
                )
            ]
        )
        self.pg_start()

        code, rid, resp_body = self.wait_for_ppp_control(
            self.PPP_CHAP, 2, ident=chap_ident
        )
        self.assertEqual(code, 2)
        self.assertEqual(rid, chap_ident)
        val_len = resp_body[0]
        self.assertEqual(val_len, 16)
        resp_digest = resp_body[1 : 1 + val_len]
        resp_user = resp_body[1 + val_len :]
        expected_digest = hashlib.md5(
            bytes([chap_ident]) + password.encode("ascii") + challenge
        ).digest()
        self.assertEqual(resp_digest, expected_digest)
        self.assertEqual(resp_user, username.encode("ascii"))

        succ_payload = struct.pack("!BBH", 3, chap_ident, 4 + 2) + b"ok"
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac_mac, session_id, self.PPP_CHAP, succ_payload, vlan=vlan
                )
            ]
        )
        self.pg_start()

    def test_pppoe_default_subif_full_session_and_padt(self):
        """A default wildcard sub-interface learns VLAN and runs full session + 0-tag PADT."""

        vlan = 456
        subif = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=vlan,
            sub_if_flags=VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_DEFAULT,
        )
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)

        try:
            self.pg0.enable_capture()
            response = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=sub_sw_if_index,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(response.retval, 0)
            pppox_sw_if_index = response.pppox_sw_if_index

            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

            ac_mac = "02:00:00:00:00:56"
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=vlan)])
            self.pg_start()
            padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.assertTrue(padr.haslayer(Dot1Q))
            self.assertEqual(padr[Dot1Q].vlan, vlan)

            session_id = 0x4567
            self.pg0.add_stream(
                [self.make_pads(ac_mac, session_id, self.AC_NAME, vlan=vlan)]
            )
            self.pg_start()
            self.wait_for_client_session(session_id)

            self.negotiate_lcp(ac_mac, session_id, vlan=vlan)
            self.negotiate_ipcp(ac_mac, session_id, client_ip="10.45.0.2", vlan=vlan)

            # Verify VLAN-tagged IPv4 data forwarding both RX and TX.
            ip_rx = IP(src="10.45.0.9", dst=self.pg0.remote_ip4) / Raw(b"hello-default")
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, session_id, self.PPP_IP, bytes(ip_rx), vlan=vlan
                    )
                ]
            )
            self.pg_start()
            fwd = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda p: not p.haslayer(IP)
            )
            self.assertEqual(fwd[IP].src, "10.45.0.9")

            # TX via pppox must carry the learned Dot1Q tag.
            route = VppIpRoute(
                self, "10.99.0.1", 32, [VppRoutePath("0.0.0.0", pppox_sw_if_index)]
            )
            route.add_vpp_config()
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=self.pg0.remote_ip4, dst="10.99.0.1")
                    / Raw(b"tx-default")
                ]
            )
            self.pg_start()
            tx_ppp = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda p: not p.haslayer(PPPoE)
            )
            self.assertTrue(tx_ppp.haslayer(Dot1Q))
            self.assertEqual(tx_ppp[Dot1Q].vlan, vlan)

            # Stop sends RFC 2516 0-tag PADT with learned Dot1Q tag.
            self.pg0.enable_capture()
            self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=2)
            padt = self.pg0.wait_for_packet(
                timeout=10,
                filter_out_fn=lambda p: not (
                    p.haslayer(PPPoED) and p[PPPoED].code == 0xA7
                ),
            )
            self.assertTrue(padt.haslayer(Dot1Q))
            self.assertEqual(padt[Dot1Q].vlan, vlan)
            self.assertEqual(padt[PPPoED].len, 0)
            self.assertEqual(len(bytes(padt[PPPoED].payload)), 0)
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub_sw_if_index)

    def test_pppoe_chap_multiple_reconnects(self):
        """CHAP-MD5 succeeds cleanly across multiple consecutive reconnects."""

        self.pg0.enable_capture()
        pppox_sw_if_index = self.add_client()
        self.set_client_auth(pppox_sw_if_index, self.AUTH_USERNAME, self.AUTH_PASSWORD)
        self.vapi.pppoeclient_set_options(pppoeclient_index=0, rediscovery_cooldown=1)

        ac_mac = "02:00:00:00:00:66"
        for i in range(3):
            if i > 0:
                self.pg0.enable_capture()
                self.vapi.cli("clear pppoe client backoff 0 immediate")
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            session_id = 0x2000 + i
            self.pg0.add_stream([self.make_pads(ac_mac, session_id, self.AC_NAME)])
            self.pg_start()
            self.wait_for_client_session(session_id)

            self.negotiate_lcp_and_chap_md5(
                ac_mac,
                session_id,
                self.AUTH_USERNAME,
                self.AUTH_PASSWORD,
                our_ident=0x30 + i,
                chap_ident=0x50 + i,
            )
            self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)

            self.pg0.add_stream([self.make_padt(ac_mac, session_id)])
            self.pg_start()
            self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

    def test_pppoe_admin_restart_clears_ipcp_address_and_default_route(self):
        """Admin restart removes IPCP WAN address and default route immediately."""

        pppox_sw_if_index, session_id, ac_mac = self.establish_session()
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_add_default_route4=True,
            add_default_route4=True,
            rediscovery_cooldown=10,
        )

        self.negotiate_lcp(ac_mac, session_id)
        self.negotiate_ipcp(
            ac_mac, session_id, client_ip="10.20.30.2", peer_ip="10.20.30.1"
        )

        def _has_wan_ip_and_default():
            addrs = [
                str(a.prefix)
                for a in self.vapi.ip_address_dump(sw_if_index=pppox_sw_if_index)
            ]
            routes = self.vapi.ip_route_dump(0, False)
            has_def = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if_index for p in r.route.paths)
                for r in routes
            )
            return any("10.20.30.2" in s for s in addrs) and has_def, (addrs, has_def)

        self.wait_for_condition(
            _has_wan_ip_and_default, "WAN IPv4 and default route installed"
        )

        response = self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=1)
        self.assertEqual(response.retval, 0)

        def _wan_cleared():
            addrs = [
                str(a.prefix)
                for a in self.vapi.ip_address_dump(sw_if_index=pppox_sw_if_index)
            ]
            routes = self.vapi.ip_route_dump(0, False)
            has_def = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if_index for p in r.route.paths)
                for r in routes
            )
            return not any("10.20.30.2" in s for s in addrs) and not has_def, (
                addrs,
                has_def,
            )

        self.wait_for_condition(
            _wan_cleared, "admin restart withdraws WAN IPv4 and default route"
        )

        # Second session must come up cleanly after clearing cooldown.
        self.vapi.cli("clear pppoe client backoff 0 immediate")
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        new_sid = 0x5679
        self.pg0.add_stream([self.make_pads(ac_mac, new_sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(new_sid)

        self.negotiate_lcp(ac_mac, new_sid, our_ident=0x45)
        self.negotiate_ipcp(
            ac_mac,
            new_sid,
            client_ip="10.20.30.3",
            peer_ip="10.20.30.1",
            our_ident=0x75,
        )
        addrs = [
            str(a.prefix)
            for a in self.vapi.ip_address_dump(sw_if_index=pppox_sw_if_index)
        ]
        self.assertTrue(any("10.20.30.3" in s for s in addrs))

    def test_pppoe_rx_interface_combined_counters(self):
        """Session input accounts RX packets and IP octets on the pppox interface."""

        pppox_sw_if_index, session_id, ac_mac = self.establish_session()
        self.vapi.sw_interface_add_del_address(
            sw_if_index=pppox_sw_if_index, prefix="10.88.0.2/32"
        )
        try:
            before_pkts = self.statistics["/if/rx"][:, pppox_sw_if_index].sum_packets()
            before_bytes = self.statistics["/if/rx"][:, pppox_sw_if_index].sum_octets()

            ip = IP(src="8.8.8.8", dst=self.pg0.remote_ip4) / Raw(b"z" * 40)
            ip_bytes = bytes(ip)
            ip_len = len(ip_bytes)
            n_pkts = 5
            pkts = [
                self.make_ppp_session_packet(ac_mac, session_id, self.PPP_IP, ip_bytes)
                for _ in range(n_pkts)
            ]
            self.pg0.add_stream(pkts)
            self.pg_start()

            def _rx_counted():
                cur = self.statistics["/if/rx"][:, pppox_sw_if_index].sum_packets()
                return cur >= before_pkts + n_pkts, cur

            self.wait_for_condition(_rx_counted, "pppox RX packet counter increments")
            after_pkts = self.statistics["/if/rx"][:, pppox_sw_if_index].sum_packets()
            after_bytes = self.statistics["/if/rx"][:, pppox_sw_if_index].sum_octets()
            self.assertEqual(after_pkts - before_pkts, n_pkts)
            self.assertEqual(after_bytes - before_bytes, n_pkts * ip_len)
        finally:
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pppox_sw_if_index, prefix="10.88.0.2/32", is_add=False
            )

    def test_pppoe_long_credentials_mtu_cap_and_cli_no_flags(self):
        """Support 200-char credentials, MTU cap below peer MRU, single-step create, and no-* CLI."""

        long_user = "u" * 200
        long_pass = "p" * 200

        self.pg0.enable_capture()
        self.vapi.cli(
            f"create pppoe client {self.pg0.name} host-uniq {self.HOST_UNIQ} "
            f"username {long_user} password {long_pass} mtu 1400 "
            "use-peer-dns add-default-route"
        )

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)
        pppox_sw_if_index = clients[0].pppox_sw_if_index
        self.assertEqual(self.normalize_api_string(clients[0].auth_user), long_user)
        self.assertEqual(clients[0].mtu, 1400)
        self.assertEqual(clients[0].use_peer_dns, 1)
        self.assertEqual(clients[0].add_default_route4, 1)
        self.assertEqual(clients[0].add_default_route6, 1)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        ac_mac = "02:00:00:00:00:77"
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        session_id = 0x7788
        self.pg0.add_stream([self.make_pads(ac_mac, session_id, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(session_id)

        # Peer negotiates MRU=1492, but configured mtu=1400 must cap L3 MTU to 1400.
        self.negotiate_lcp_and_chap_md5(
            ac_mac, session_id, long_user, long_pass, our_mru=1492
        )
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)

        sw_if = self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if_index)[0]
        self.assertEqual(sw_if.mtu[0], 1400)

        self.vapi.cli("set pppoe client 0 no-use-peer-dns no-add-default-route")
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(clients[0].use_peer_dns, 0)
        self.assertEqual(clients[0].add_default_route4, 0)
        self.assertEqual(clients[0].add_default_route6, 0)

    def test_pppoe_custom_ifname_collision_and_reserved_rejected(self):
        """Reject colliding or reserved custom_ifname values and preserve existing interfaces."""

        # Existing hardware/system interfaces must fail with VALUE_EXIST (-81).
        for existing_name in (self.pg0.name, "local0"):
            with self.assertRaises(UnexpectedApiReturnValueError) as ctx:
                self.vapi.pppoeclient_add_del(
                    is_add=True,
                    sw_if_index=self.pg0.sw_if_index,
                    host_uniq=self.HOST_UNIQ,
                    custom_ifname=existing_name,
                )
            self.assertEqual(ctx.exception.retval, -81)

        # Reserved "pppox*" prefix must fail with INVALID_VALUE (-7).
        with self.assertRaises(UnexpectedApiReturnValueError) as ctx:
            self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=self.HOST_UNIQ,
                custom_ifname="pppox0",
            )
        self.assertEqual(ctx.exception.retval, -7)

        # Active custom name on one session cannot be claimed by another session.
        resp1 = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            custom_ifname="wan0",
        )
        self.assertEqual(resp1.retval, 0)

        with self.assertRaises(UnexpectedApiReturnValueError) as ctx:
            self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=self.HOST_UNIQ + 1,
                custom_ifname="wan0",
            )
        self.assertEqual(ctx.exception.retval, -81)

        # Clean up all clients and verify pg0 name lookup remains completely intact.
        self.delete_all_clients()
        self.assertEqual(
            len(self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)), 0
        )
        pg0_by_name = self.vapi.sw_interface_dump(
            name_filter_valid=True, name_filter=self.pg0.name
        )
        self.assertEqual(len(pg0_by_name), 1)
        self.assertEqual(pg0_by_name[0].sw_if_index, self.pg0.sw_if_index)
        cli_show = self.vapi.cli(f"show interface {self.pg0.name}")
        self.assertIn(self.pg0.name, cli_show)

    def test_pppoe_api_coverage_details_clear_and_trace_redaction(self):
        """Cover pppoeclient_control_history_clear, new details fields, MS-DNS, and API trace redaction."""

        secret_add = "AddDelTopSecretPass42!"
        secret_set = "SetOptTopSecretPass99!"

        self.vapi.cli("api trace free")
        self.vapi.cli("api trace on")

        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=secret_add,
            use_peer_dns=True,
            add_default_route4=True,
        )
        self.assertEqual(resp.retval, 0)

        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            password=secret_set,
            rediscovery_cooldown=17,
        )
        # Emit a regular traced API call so api trace dump is guaranteed non-empty.
        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), 1)

        trace_out = self.vapi.cli("api trace dump")
        self.assertIn("pppoeclient_dump", trace_out)
        self.assertNotIn(secret_add, trace_out)
        self.assertNotIn(secret_set, trace_out)

        # Complete discovery + LCP + IPCP with MS-DNS1 (129) and MS-DNS2 (131).
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        ac_mac = "02:00:00:00:00:71"
        session_id = 0x3710
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.add_stream([self.make_pads(ac_mac, session_id, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(session_id)

        self.negotiate_lcp(ac_mac, session_id)

        client_ip = "10.77.0.2"
        peer_ip = "10.77.0.1"
        dns1 = "8.8.8.8"
        dns2 = "1.1.1.1"
        while True:
            _, ident, opts = self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)
            ip_opt, rest1 = self.split_ppp_option(opts, self.CI_IP_ADDR)
            dns1_opt, rest2 = self.split_ppp_option(rest1, self.CI_MS_DNS1)
            dns2_opt, other = self.split_ppp_option(rest2, self.CI_MS_DNS2)
            if other:
                self.send_ppp_control(
                    ac_mac, session_id, self.PPP_IPCP, self.PPP_CONFREJ, ident, other
                )
                continue
            nak_opts = b""
            if ip_opt and ip_opt[2:6] != socket.inet_aton(client_ip):
                nak_opts += struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(
                    client_ip
                )
            if dns1_opt and dns1_opt[2:6] != socket.inet_aton(dns1):
                nak_opts += struct.pack("!BB", self.CI_MS_DNS1, 6) + socket.inet_aton(
                    dns1
                )
            if dns2_opt and dns2_opt[2:6] != socket.inet_aton(dns2):
                nak_opts += struct.pack("!BB", self.CI_MS_DNS2, 6) + socket.inet_aton(
                    dns2
                )
            if nak_opts:
                self.send_ppp_control(
                    ac_mac,
                    session_id,
                    self.PPP_IPCP,
                    self.PPP_CONFNAK,
                    ident,
                    nak_opts,
                )
            else:
                self.send_ppp_control(
                    ac_mac, session_id, self.PPP_IPCP, self.PPP_CONFACK, ident, opts
                )
                break

        peer_opts = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(peer_ip)
        self.send_ppp_control(
            ac_mac, session_id, self.PPP_IPCP, self.PPP_CONFREQ, 0x79, peer_opts
        )
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFACK, ident=0x79)

        def _details_populated():
            d = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            ok = (
                str(d.ipv4_local) == client_ip
                and str(d.ipv4_peer) == peer_ip
                and str(d.peer_dns4_primary) == dns1
                and str(d.peer_dns4_secondary) == dns2
            )
            return ok, d

        d = self.wait_for_condition(
            _details_populated, "pppoeclient_details IPCP and MS-DNS fields populated"
        )
        self.assertEqual(d.rediscovery_cooldown, 17)
        self.assertEqual(d.dhcp6_pd_consumer_sw_if_index, 0xFFFFFFFF)
        self.assertFalse(d.dhcp6_pd_consumer_present)

        # Exercise pppoeclient_control_history_clear binary API on client and orphan rings.
        self.assertGreaterEqual(
            len(
                self.vapi.pppoeclient_control_history_dump(
                    pppoeclient_index=0, orphan=False
                )
            ),
            2,
        )
        clr_resp = self.vapi.pppoeclient_control_history_clear(
            pppoeclient_index=0, orphan=False
        )
        self.assertEqual(clr_resp.retval, 0)
        self.assertEqual(
            len(
                self.vapi.pppoeclient_control_history_dump(
                    pppoeclient_index=0, orphan=False
                )
            ),
            0,
        )

        # Produce an ambiguous host-uniq-less PADO across two DISCOVERY clients
        # so it lands in orphan control history, then clear via binary API.
        self.delete_all_clients()
        self.add_client(host_uniq=0x11111111)
        self.add_client(host_uniq=0x22222222)
        self.pg0.add_stream([self.make_pado("02:00:00:00:00:99", b"", host_uniq=None)])
        self.pg_start()
        self.wait_for_condition(
            lambda: (
                len(
                    self.vapi.pppoeclient_control_history_dump(
                        pppoeclient_index=0, orphan=True
                    )
                )
                >= 1,
                None,
            ),
            "orphan PADO recorded",
        )
        clr_orphan = self.vapi.pppoeclient_control_history_clear(
            pppoeclient_index=0, orphan=True
        )
        self.assertEqual(clr_orphan.retval, 0)
        self.assertEqual(
            len(
                self.vapi.pppoeclient_control_history_dump(
                    pppoeclient_index=0, orphan=True
                )
            ),
            0,
        )

    def test_pppoe_pap_success_nak_and_chap_failure_backoff(self):
        """Verify PAP Auth-Ack enters IPCP, while PAP Auth-Nak and CHAP Failure trigger auth-fail backoff."""

        self.vapi.cli("set pppoe client backoff-jitter 0")
        pppox_sw_if_index = self.add_client()
        self.pg0.enable_capture()
        self.set_client_auth(pppox_sw_if_index, self.AUTH_USERNAME, self.AUTH_PASSWORD)

        ac_mac = "02:00:00:00:00:72"

        # 1. PAP positive flow: peer offers PAP (0xC023) -> client sends PAP Auth-Req -> Ack -> IPCP.
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        sid1 = 0x3101
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid1, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid1)

        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.send_ppp_control(ac_mac, sid1, self.PPP_LCP, self.PPP_CONFACK, ident, opts)
        pap_opt = struct.pack("!BBH", self.CI_AUTHTYPE, 4, self.PPP_PAP)
        self.send_ppp_control(
            ac_mac, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x81, pap_opt
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x81)

        code, pap_id, pap_body = self.wait_for_ppp_control(self.PPP_PAP, 1)
        self.assertEqual(code, 1)
        ulen = pap_body[0]
        plen = pap_body[1 + ulen]
        self.assertEqual(pap_body[1 : 1 + ulen], self.AUTH_USERNAME.encode("ascii"))
        self.assertEqual(
            pap_body[2 + ulen : 2 + ulen + plen], self.AUTH_PASSWORD.encode("ascii")
        )

        self.send_ppp_control(
            ac_mac, sid1, self.PPP_PAP, 2, pap_id, struct.pack("!B", 2) + b"ok"
        )
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)

        # Tear down with PADT and wake immediately to test PAP Auth-Nak.
        self.pg0.add_stream([self.make_padt(ac_mac, sid1)])
        self.pg_start()
        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)
        self.pg0.enable_capture()
        self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=3)

        # 2. PAP negative flow: PAP Auth-Nak (code=3) -> auth-fail #1 (30s backoff).
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        sid2 = 0x3102
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid2, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid2)

        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.send_ppp_control(ac_mac, sid2, self.PPP_LCP, self.PPP_CONFACK, ident, opts)
        self.send_ppp_control(
            ac_mac, sid2, self.PPP_LCP, self.PPP_CONFREQ, 0x82, pap_opt
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x82)

        _, pap_id2, _ = self.wait_for_ppp_control(self.PPP_PAP, 1)
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid2, self.PPP_PAP, 3, pap_id2, struct.pack("!B", 3) + b"bad"
        )
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, sid2, self.PPP_LCP, self.PPP_TERMACK, term_id)

        def _auth_fail_one():
            c = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            return (
                c.client_state == 1
                and c.consecutive_auth_failures == 1
                and c.last_disconnect_reason == 5
            ), c

        self.wait_for_condition(_auth_fail_one, "PAP Auth-Nak triggers auth-fail #1")

        # Wake via OPEN (preserves consecutive_auth_failures == 1) to test CHAP Failure (code=4).
        self.pg0.enable_capture()
        self.vapi.pppoeclient_session_action(pppoeclient_index=0, action=3)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        sid3 = 0x3103
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid3, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid3)

        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.send_ppp_control(ac_mac, sid3, self.PPP_LCP, self.PPP_CONFACK, ident, opts)
        chap_opt = struct.pack("!BBHB", self.CI_AUTHTYPE, 5, self.PPP_CHAP, 5)
        self.send_ppp_control(
            ac_mac, sid3, self.PPP_LCP, self.PPP_CONFREQ, 0x83, chap_opt
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x83)

        challenge = b"\x22" * 16
        chal_id = 0x55
        chal_payload = (
            struct.pack("!BBH", 1, chal_id, 4 + 1 + len(challenge) + 6)
            + bytes([len(challenge)])
            + challenge
            + b"bas-ac"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid3, self.PPP_CHAP, chal_payload)]
        )
        self.pg_start()
        self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=chal_id)

        # Send real CHAP Failure (code=4).
        fail_payload = struct.pack("!BBH", 4, chal_id, 4 + 10) + b"bad secret"
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid3, self.PPP_CHAP, fail_payload)]
        )
        self.pg_start()
        _, term_id2, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, sid3, self.PPP_LCP, self.PPP_TERMACK, term_id2)

        def _auth_fail_two():
            c = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            return (
                c.client_state == 1
                and c.consecutive_auth_failures == 2
                and c.last_disconnect_reason == 5
            ), c

        self.wait_for_condition(_auth_fail_two, "CHAP Failure triggers auth-fail #2")
        backoff_out = self.vapi.cli("show pppoe client backoff")
        self.assertIn("auth-failures 2", backoff_out)

    def test_pppoe_long_tlvs_repeated_eap_and_unterminated_chap_challenge(self):
        """Handle 80B AC-Cookie + 40B Service/AC-Name, repeated EAP options, and non-NUL CHAP challenge."""

        svc_40 = b"s" * 40
        ac_40 = b"a" * 40
        cookie_80 = b"K" * 80
        ac_mac = "02:00:00:00:00:74"
        sid = 0x4401

        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            service_name=svc_40.decode("ascii"),
            configured_ac_name=ac_40.decode("ascii"),
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(resp.retval, 0)

        padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        padi_svc = [
            t.tag_value
            for t in padi.getlayer(PPPoED_Tags).tag_list
            if t.tag_type == 0x0101
        ]
        self.assertEqual(padi_svc, [svc_40])

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado(ac_mac, ac_40, cookie=cookie_80, service_name=svc_40)]
        )
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        echoed_cookie = [
            t.tag_value
            for t in padr.getlayer(PPPoED_Tags).tag_list
            if t.tag_type == 0x0104
        ]
        self.assertEqual(echoed_cookie, [cookie_80])

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pads(ac_mac, sid, ac_40, cookie=cookie_80, service_name=svc_40)]
        )
        self.pg_start()
        detail = self.wait_for_client_session(sid)
        self.assertEqual(
            self.normalize_api_string(detail.ac_name), ac_40.decode("ascii")
        )
        self.assertEqual(
            self.normalize_api_string(detail.service_name), svc_40.decode("ascii")
        )

        # ACK client's LCP Conf-Req, then send oversized repeated 4-byte CI_AUTHTYPE=PPP_EAP options.
        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, ident, opts)

        repeated_eap = struct.pack("!BBH", self.CI_AUTHTYPE, 4, self.PPP_EAP) * 100
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x91, repeated_eap
        )
        pkt = self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: (
                self.parse_ppp_control(p, self.PPP_LCP) is None
                or self.parse_ppp_control(p, self.PPP_LCP)[1] != 0x91
            ),
        )
        resp_code, _, _ = self.parse_ppp_control(pkt, self.PPP_LCP)
        self.assertIn(resp_code, (self.PPP_CONFNAK, self.PPP_CONFREJ))

        # Now send valid CHAP-MD5 LCP Conf-Req and a CHAP Challenge with NO trailing NUL in peer-name.
        chap_opt = struct.pack("!BBHB", self.CI_AUTHTYPE, 5, self.PPP_CHAP, 5)
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x92, chap_opt
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x92)

        challenge = b"\x33" * 16
        non_nul_peer = b"NONULBASNAME"
        chal_id = 0x66
        chal_payload = (
            struct.pack("!BBH", 1, chal_id, 4 + 1 + len(challenge) + len(non_nul_peer))
            + bytes([len(challenge)])
            + challenge
            + non_nul_peer
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid, self.PPP_CHAP, chal_payload)]
        )
        self.pg_start()
        _, rid, resp_body = self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=chal_id)
        self.assertEqual(rid, chal_id)
        expected_md5 = hashlib.md5(
            bytes([chal_id]) + self.AUTH_PASSWORD.encode("ascii") + challenge
        ).digest()
        self.assertEqual(resp_body[1:17], expected_md5)

        succ_payload = struct.pack("!BBH", 3, chal_id, 6) + b"ok"
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid, self.PPP_CHAP, succ_payload)]
        )
        self.pg_start()
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)

    def test_pppoe_dot1ad_qinq_and_non_exact_vlan_isolation(self):
        """Support 802.1ad QinQ (0x88a8 VLAN 100 + 0x8100 VLAN 200) and isolate non-exact VLAN 100 from VLAN 200."""

        qinq_vlan = (0x88A8, 100, 200)
        flags_qinq = (
            VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_TWO_TAGS
            | VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_DOT1AD
            | VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_EXACT_MATCH
        )
        qinq_sub = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=100200,
            outer_vlan_id=100,
            inner_vlan_id=200,
            sub_if_flags=flags_qinq,
        )
        qinq_sw_if = qinq_sub.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=qinq_sw_if, flags=1)

        try:
            self.pg0.enable_capture()
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=qinq_sw_if,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(resp.retval, 0)
            pppox_sw_if = resp.pppox_sw_if_index

            padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.assertEqual(padi[Ether].type, 0x88A8)
            self.assertTrue(padi.haslayer(Dot1AD))
            self.assertEqual(padi[Dot1AD].vlan, 100)
            self.assertTrue(padi.haslayer(Dot1Q))
            self.assertEqual(padi[Dot1Q].vlan, 200)

            ac_mac = "02:00:00:00:00:75"
            sid = 0x5501
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=qinq_vlan)])
            self.pg_start()
            padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.assertEqual(padr[Ether].type, 0x88A8)
            self.assertEqual(padr[Dot1AD].vlan, 100)
            self.assertEqual(padr[Dot1Q].vlan, 200)

            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pads(ac_mac, sid, self.AC_NAME, vlan=qinq_vlan)]
            )
            self.pg_start()
            self.wait_for_client_session(sid)

            self.negotiate_lcp(ac_mac, sid, vlan=qinq_vlan)
            self.negotiate_ipcp(
                ac_mac, sid, client_ip="10.66.0.2", peer_ip="10.66.0.1", vlan=qinq_vlan
            )

            # QinQ RX forwarding.
            ip_rx = IP(src="10.66.0.9", dst=self.pg0.remote_ip4) / Raw(b"qinq-rx")
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, sid, self.PPP_IP, bytes(ip_rx), vlan=qinq_vlan
                    )
                ]
            )
            self.pg_start()
            fwd = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda p: not p.haslayer(IP)
            )
            self.assertEqual(fwd[IP].src, "10.66.0.9")

            # QinQ TX forwarding.
            route = VppIpRoute(
                self, "10.166.0.1", 32, [VppRoutePath("0.0.0.0", pppox_sw_if)]
            )
            route.add_vpp_config()
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=self.pg0.remote_ip4, dst="10.166.0.1")
                    / Raw(b"qinq-tx")
                ]
            )
            self.pg_start()
            tx_ppp = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda p: not p.haslayer(PPPoE)
            )
            self.assertEqual(tx_ppp[Ether].type, 0x88A8)
            self.assertEqual(tx_ppp[Dot1AD].vlan, 100)
            self.assertEqual(tx_ppp[Dot1Q].vlan, 200)
            route.remove_vpp_config()
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(qinq_sw_if)

        # Part 2: non-exact-match single-tag VLAN 100 sub-interface must NOT hijack VLAN 200 frames.
        sub100 = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=100,
            outer_vlan_id=100,
            sub_if_flags=VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_ONE_TAG,
        )
        sub100_sw_if = sub100.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub100_sw_if, flags=1)

        try:
            self.pg0.enable_capture()
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=sub100_sw_if,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(resp.retval, 0)
            pppox100 = resp.pppox_sw_if_index
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

            ac_mac = "02:00:00:00:00:76"
            # VLAN 200 PADO must NOT match or advance the VLAN 100 client.
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=200)])
            self.pg_start()
            self.pg0.assert_nothing_captured(
                timeout=0.5, filter_out_fn=self.is_not_padr
            )
            self.assertEqual(
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].client_state,
                1,
            )

            # Establish session on VLAN 100, then verify VLAN 200 session frames are not hijacked.
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=100)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            sid100 = 0x5502
            self.pg0.add_stream(
                [self.make_pads(ac_mac, sid100, self.AC_NAME, vlan=100)]
            )
            self.pg_start()
            self.wait_for_client_session(sid100)
            self.negotiate_lcp(ac_mac, sid100, vlan=100)
            self.negotiate_ipcp(ac_mac, sid100, client_ip="10.67.0.2", vlan=100)

            before_rx = self.statistics["/if/rx"][:, pppox100].sum_packets()
            ip200 = IP(src="10.67.0.9", dst=self.pg0.remote_ip4) / Raw(b"wrong-vlan")
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, sid100, self.PPP_IP, bytes(ip200), vlan=200
                    )
                ]
            )
            self.pg_start()
            self.sleep(0.2)
            self.assertEqual(
                self.statistics["/if/rx"][:, pppox100].sum_packets(), before_rx
            )

            # Matching VLAN 100 session frame IS accepted.
            ip100 = IP(src="10.67.0.8", dst=self.pg0.remote_ip4) / Raw(b"right-vlan")
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, sid100, self.PPP_IP, bytes(ip100), vlan=100
                    )
                ]
            )
            self.pg_start()
            self.wait_for_condition(
                lambda: (
                    self.statistics["/if/rx"][:, pppox100].sum_packets()
                    >= before_rx + 1,
                    self.statistics["/if/rx"][:, pppox100].sum_packets(),
                ),
                "VLAN 100 session packet accepted",
            )
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub100_sw_if)

    def test_pppoe_qinq_inner_vlan_any_learns_concrete_tag(self):
        """QinQ inner VLAN wildcard: the client learns the concrete inner tag from PADO and reuses it."""

        outer_vlan = 120
        configured_inner = 220
        observed_inner = 999
        observed_vlan = (0x88A8, outer_vlan, observed_inner)
        flags = (
            VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_TWO_TAGS
            | VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_DOT1AD
            | VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_INNER_VLAN_ID_ANY
        )
        subif = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=outer_vlan * 1000,
            outer_vlan_id=outer_vlan,
            inner_vlan_id=configured_inner,
            sub_if_flags=flags,
        )
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)

        try:
            self.pg0.enable_capture()
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=sub_sw_if_index,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(resp.retval, 0)
            pppox_sw_if = resp.pppox_sw_if_index

            # Before any packet is received, the initial PADI uses the
            # configured outer/inner pair.
            padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.assertEqual(padi[Ether].type, 0x88A8)
            self.assertEqual(padi[Dot1AD].vlan, outer_vlan)
            self.assertEqual(padi[Dot1Q].vlan, configured_inner)

            # A PADO arriving with a different inner tag still matches the
            # wildcard sub-interface and teaches the client the real tag.
            ac_mac = "02:00:00:00:00:77"
            sid = 0x5601
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pado(ac_mac, self.AC_NAME, vlan=observed_vlan)]
            )
            self.pg_start()
            padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.assertEqual(padr[Ether].type, 0x88A8)
            self.assertEqual(padr[Dot1AD].vlan, outer_vlan)
            self.assertEqual(padr[Dot1Q].vlan, observed_inner)

            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pads(ac_mac, sid, self.AC_NAME, vlan=observed_vlan)]
            )
            self.pg_start()
            self.wait_for_client_session(sid)

            # PPP control and data traffic keep using the learned inner tag.
            self.negotiate_lcp(ac_mac, sid, vlan=observed_vlan)
            self.negotiate_ipcp(
                ac_mac,
                sid,
                client_ip="10.68.0.2",
                peer_ip="10.68.0.1",
                vlan=observed_vlan,
            )

            ip_rx = IP(src="10.68.0.9", dst=self.pg0.remote_ip4) / Raw(b"qinq-any-rx")
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, sid, self.PPP_IP, bytes(ip_rx), vlan=observed_vlan
                    )
                ]
            )
            self.pg_start()
            fwd = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda p: not p.haslayer(IP)
            )
            self.assertEqual(fwd[IP].src, "10.68.0.9")

            # TX forwarding to the pppox interface reuses the learned tags.
            route = VppIpRoute(
                self, "10.168.0.1", 32, [VppRoutePath("0.0.0.0", pppox_sw_if)]
            )
            route.add_vpp_config()
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                    / IP(src=self.pg0.remote_ip4, dst="10.168.0.1")
                    / Raw(b"qinq-any-tx")
                ]
            )
            self.pg_start()
            tx = self.pg0.wait_for_packet(
                timeout=10, filter_out_fn=lambda p: not p.haslayer(PPPoE)
            )
            self.assertEqual(tx[Ether].type, 0x88A8)
            self.assertEqual(tx[Dot1AD].vlan, outer_vlan)
            self.assertEqual(tx[Dot1Q].vlan, observed_inner)
            route.remove_vpp_config()
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub_sw_if_index)

    def test_pppoe_disable_default_route6_online_withdraws_fib_route(self):
        """Disabling add-default-route6 online withdraws ::/0 from IPv6 FIB without residue."""

        pppox_sw_if_index, session_id, ac_mac = self.establish_session()
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_add_default_route6=True,
            add_default_route6=True,
        )

        self.negotiate_lcp(ac_mac, session_id)
        self.negotiate_ipv6cp(ac_mac, session_id)
        self.assert_ipv6cp_opened()

        def _has_default_route6():
            routes = self.vapi.ip_route_dump(0, True)
            found = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if_index for p in r.route.paths)
                for r in routes
            )
            return found, routes

        self.wait_for_condition(
            _has_default_route6, "IPv6 default route ::/0 installed"
        )

        # Turn off add_default_route6 online while keeping the PPPoE session UP.
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_add_default_route6=True,
            add_default_route6=False,
        )

        def _no_default_route6():
            routes = self.vapi.ip_route_dump(0, True)
            found = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if_index for p in r.route.paths)
                for r in routes
            )
            return not found, routes

        self.wait_for_condition(
            _no_default_route6, "online add_default_route6=False withdraws ::/0"
        )
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            3,
        )

        # Re-enable online -> ::/0 comes back -> delete client -> ::/0 leaves no residue.
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0,
            set_add_default_route6=True,
            add_default_route6=True,
        )
        self.wait_for_condition(
            _has_default_route6, "re-enabling add_default_route6 re-installs ::/0"
        )
        self.remove_client()
        self.wait_for_condition(
            _no_default_route6, "client deletion withdraws ::/0 cleanly"
        )

    def test_pppoe_scale_beyond_old_128_limit(self):
        """Scale past the legacy NUM_PPP=128 cap and negotiate session on client #140."""

        total_clients = 140
        base_hu = 0x50000
        for i in range(total_clients):
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=base_hu + i,
            )
            self.assertEqual(resp.retval, 0)

        clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(clients), total_clients)
        c139 = [c for c in clients if c.host_uniq == base_hu + total_clients - 1][0]
        self.assertGreaterEqual(c139.pppox_unit, 139)

        target_hu = c139.host_uniq
        target_hu_bytes = target_hu.to_bytes(4, "big")

        def is_padi_for_target(pkt):
            pppoed = pkt.getlayer(PPPoED)
            if pppoed is None or pppoed.code != 0x09:
                return False
            tags = pkt.getlayer(PPPoED_Tags)
            if tags is None:
                return False
            return any(
                t.tag_type == 0x0103 and t.tag_value == target_hu_bytes
                for t in tags.tag_list
            )

        def is_padr_for_target(pkt):
            pppoed = pkt.getlayer(PPPoED)
            if pppoed is None or pppoed.code != 0x19:
                return False
            tags = pkt.getlayer(PPPoED_Tags)
            if tags is None:
                return False
            return any(
                t.tag_type == 0x0103 and t.tag_value == target_hu_bytes
                for t in tags.tag_list
            )

        self.pg0.enable_capture()
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=c139.pppoeclient_index,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=lambda p: not is_padi_for_target(p)
        )

        ac_mac = "02:00:00:00:00:8C"
        session_id = 0x5140
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, host_uniq=target_hu)])
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10, filter_out_fn=lambda p: not is_padr_for_target(p)
        )

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pads(ac_mac, session_id, self.AC_NAME, host_uniq=target_hu)]
        )
        self.pg_start()
        self.wait_for_client_state(target_hu, 3, session_id)

        self.negotiate_lcp(ac_mac, session_id)
        self.negotiate_ipcp(
            ac_mac, session_id, client_ip="10.140.0.2", peer_ip="10.140.0.1"
        )

        def _c139_has_ip():
            d = self.wait_for_client_state(target_hu, 3, session_id)
            return (
                str(d.ipv4_local) == "10.140.0.2" and str(d.ipv4_peer) == "10.140.0.1"
            ), d

        self.wait_for_condition(
            _c139_has_ip, "client #140 installed negotiated IPv4 address"
        )

        self.delete_all_clients()
        self.assertEqual(
            len(self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)), 0
        )

    def test_pppoe_lcp_echo_timeout_disconnect_reason(self):
        """LCP Echo timeout must emit Term-Req and report ECHO_TIMEOUT (2), not PPP_DEAD (4)."""

        _, sid, ac_mac = self.establish_session()
        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipcp(ac_mac, sid)

        # First keepalive interval: Echo-Req answered with Echo-Reply stays up.
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 10.5")
        self.sleep(0.05)
        _, echo_id, _ = self.wait_for_ppp_control(self.PPP_LCP, 9)
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, 10, echo_id, struct.pack("!I", 0x11223344)
        )
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            3,
        )

        # Five consecutive unanswered Echo-Requests before the sixth interval closes LCP.
        for _ in range(5):
            self.pg0.enable_capture()
            self.vapi.cli("set clock adjust 10.5")
            self.sleep(0.05)
            self.wait_for_ppp_control(self.PPP_LCP, 9)

        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 10.5")
        self.sleep(0.05)
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_TERMACK, term_id)

        def _is_echo_timeout():
            c = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            return c.client_state == 1 and c.last_disconnect_reason == 2, c

        self.wait_for_condition(
            _is_echo_timeout, "LCP Echo timeout records reason ECHO_TIMEOUT (2)"
        )
        debug = self.vapi.cli("show pppoe client debug")
        self.assertIn("last-disconnect echo-timeout", debug)
        self.assertNotIn("last-disconnect ppp-dead", debug)

    def test_pppoe_lcp_protocol_reject_unknown_control_proto(self):
        """Unknown control protocols (>= 0x8000) receive LCP Protocol-Reject; IPv6CP Prot-Rej spares IPCP."""

        _, sid, ac_mac = self.establish_session()
        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipcp(ac_mac, sid)
        self.negotiate_ipv6cp(ac_mac, sid)

        for unknown_proto in (0x80FD, 0x8053):
            unknown_payload = self.ppp_control_payload(
                self.PPP_CONFREQ, 0x31, b"\x12\x06\x00\x00\x00\x01"
            )
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac, sid, unknown_proto, unknown_payload
                    )
                ]
            )
            self.pg_start()
            _, _, rej_body = self.wait_for_ppp_control(self.PPP_LCP, 8)
            self.assertGreaterEqual(len(rej_body), 2 + len(unknown_payload))
            self.assertEqual(struct.unpack("!H", rej_body[:2])[0], unknown_proto)
            self.assertEqual(rej_body[2 : 2 + len(unknown_payload)], unknown_payload)

        # Peer rejects IPv6CP -> IPv6CP stops while LCP and IPv4 IPCP stay OPENED.
        self.send_ppp_control(
            ac_mac,
            sid,
            self.PPP_LCP,
            8,
            0x44,
            struct.pack("!H", self.PPP_IPV6CP) + self.ppp_control_payload(1, 1),
        )

        def _ipv6cp_down_ipcp_up():
            dbg = self.vapi.cli("show pppoe client debug")
            return (
                "lcp OPENED" in dbg
                and "ipcp OPENED" in dbg
                and "ipv6cp OPENED" not in dbg
            ), dbg

        self.wait_for_condition(
            _ipv6cp_down_ipcp_up,
            "peer Protocol-Reject for IPv6CP leaves IPv4 IPCP OPENED",
        )

    def test_pppoe_backoff_jitter_cli(self):
        """'set pppoe client backoff-jitter' is the single command for the jitter."""

        out1 = self.vapi.cli("set pppoe client backoff-jitter 0.15")
        self.assertIn("150", out1)
        self.assertIn("jitter-permille 150", self.vapi.cli("show pppoe client backoff"))

        out2 = self.vapi.cli("set pppoe client backoff-jitter 0.25")
        self.assertIn("250", out2)
        self.assertIn("jitter-permille 250", self.vapi.cli("show pppoe client backoff"))

        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli("set pppoe client backoff-jitter 0.8")
        self.assertIn("jitter-permille 250", self.vapi.cli("show pppoe client backoff"))

        out3 = self.vapi.cli("set pppoe client backoff-jitter 0")
        self.assertIn("0", out3)

    def test_pppoe_rfc1321_md5_rfc1994_vectors(self):
        """Verify RFC 1321 MD5 / RFC 1994 CHAP-MD5 vectors via vnet crypto including empty/255B secrets & re-auth."""

        ac_mac = "02:00:00:00:00:95"
        pppox_sw_if_index = self.add_client()

        def _dial_with_auth(sid, user, password, our_ident):
            self.pg0.enable_capture()
            self.set_client_auth(pppox_sw_if_index, user, password)
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
            self.pg_start()
            self.wait_for_client_session(sid)

            _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, ident, opts
            )
            chap_opt = struct.pack("!BBHB", self.CI_AUTHTYPE, 5, self.PPP_CHAP, 5)
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, our_ident, chap_opt
            )
            self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=our_ident)

        # Vector A: RFC 1321 MD5("abc") via empty password (id=0x61 'a', secret="", challenge=b"bc").
        sid_a = 0x6101
        _dial_with_auth(sid_a, "user", "", 0xA1)
        chal_a = (
            struct.pack("!BBH", 1, 0x61, 4 + 1 + 2 + 5) + bytes([2]) + b"bc" + b"bas-a"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid_a, self.PPP_CHAP, chal_a)]
        )
        self.pg_start()
        _, rid_a, body_a = self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=0x61)
        self.assertEqual(rid_a, 0x61)
        self.assertEqual(body_a[0], 16)
        self.assertEqual(body_a[1:17].hex(), "900150983cd24fb0d6963f7d28e17f72")
        self.send_ppp_control(ac_mac, sid_a, self.PPP_CHAP, 3, 0x61, b"ok")
        self.negotiate_ipcp(ac_mac, sid_a, client_ip="10.95.1.2", peer_ip="10.95.1.1")

        # Vector B: RFC 1321 MD5("1234567890" * 8) = 57edf4a22be3c955ac49da2e2107b67a.
        sid_b = 0x6102
        secret_b = "234567890" + ("1234567890" * 3)
        chal_bytes_b = b"1234567890" * 4
        _dial_with_auth(sid_b, "user", secret_b, 0xA2)
        chal_b = (
            struct.pack("!BBH", 1, 0x31, 4 + 1 + len(chal_bytes_b) + 7)
            + bytes([len(chal_bytes_b)])
            + chal_bytes_b
            + b"rfc1321"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid_b, self.PPP_CHAP, chal_b)]
        )
        self.pg_start()
        _, rid_b, body_b = self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=0x31)
        self.assertEqual(rid_b, 0x31)
        self.assertEqual(body_b[0], 16)
        self.assertEqual(body_b[1:17].hex(), "57edf4a22be3c955ac49da2e2107b67a")
        self.send_ppp_control(ac_mac, sid_b, self.PPP_CHAP, 3, 0x31, b"ok")
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)

        # Vector C: 255B max password + 64B binary challenge + runtime NETWORK re-auth.
        sid_c = 0x6103
        secret_c = ("S3cr3tKey!" * 26)[:255]
        _dial_with_auth(sid_c, "user255", secret_c, 0xA3)
        chal1_c = b"\x00\x01\xff\x7f" * 4
        pkt1_c = (
            struct.pack("!BBH", 1, 0x41, 4 + 1 + len(chal1_c) + 5)
            + bytes([len(chal1_c)])
            + chal1_c
            + b"bras1"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid_c, self.PPP_CHAP, pkt1_c)]
        )
        self.pg_start()
        _, _, r1_c = self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=0x41)
        self.assertEqual(
            r1_c[1:17],
            hashlib.md5(bytes([0x41]) + secret_c.encode("ascii") + chal1_c).digest(),
        )
        self.send_ppp_control(ac_mac, sid_c, self.PPP_CHAP, 3, 0x41, b"ok")
        self.negotiate_ipcp(ac_mac, sid_c, client_ip="10.95.3.2", peer_ip="10.95.3.1")

        # Runtime CHAP re-authentication while already in NETWORK phase.
        reauth_id = 0x77
        bin_chal = b"\x00\xff\x10\x80\x55\xaa\x01\xfe" * 8
        pkt2_c = (
            struct.pack("!BBH", 1, reauth_id, 4 + 1 + len(bin_chal) + 11)
            + bytes([len(bin_chal)])
            + bin_chal
            + b"BRAS-REAUTH"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, sid_c, self.PPP_CHAP, pkt2_c)]
        )
        self.pg_start()
        _, rid2, r2_c = self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=reauth_id)
        self.assertEqual(rid2, reauth_id)
        self.assertEqual(
            r2_c[1:17],
            hashlib.md5(
                bytes([reauth_id]) + secret_c.encode("ascii") + bin_chal
            ).digest(),
        )
        self.assertEqual(r2_c[17:], b"user255")
        self.send_ppp_control(ac_mac, sid_c, self.PPP_CHAP, 3, reauth_id, b"ok")
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            3,
        )

    def test_pppoe_live_pool_growth_preserves_early_sessions(self):
        """Online pool growth (>140 new clients) must not leave dangling FSM pointers on active sessions."""

        early_specs = [
            (
                0x70000,
                "02:00:00:00:70:01",
                0x7001,
                "10.70.0.2",
                "10.70.0.1",
                "0200000000007001",
            ),
            (
                0x70001,
                "02:00:00:00:70:02",
                0x7002,
                "10.70.1.2",
                "10.70.1.1",
                "0200000000007002",
            ),
        ]
        early_sw_ifs = []

        for idx, (hu, ac_mac, sid, cip, pip, peer_iid_hex) in enumerate(early_specs):
            self.pg0.enable_capture()
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=hu,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
                add_default_route4=(idx == 0),
                add_default_route6=(idx == 0),
            )
            self.assertEqual(resp.retval, 0)
            early_sw_ifs.append(resp.pppox_sw_if_index)
            hu_bytes = hu.to_bytes(4, "big")
            self.pg0.wait_for_packet(
                timeout=10,
                filter_out_fn=lambda p, hb=hu_bytes: not (
                    p.haslayer(PPPoED)
                    and p[PPPoED].code == 0x09
                    and p.haslayer(PPPoED_Tags)
                    and any(
                        t.tag_type == 0x0103 and t.tag_value == hb
                        for t in p[PPPoED_Tags].tag_list
                    )
                ),
            )

            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, host_uniq=hu)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pads(ac_mac, sid, self.AC_NAME, host_uniq=hu)]
            )
            self.pg_start()
            self.wait_for_client_state(hu, 3, sid)

            # Negotiate LCP + IPCP + IPv6CP for this early session.
            _, ident, opts = self.wait_for_ppp_control_session(
                sid, self.PPP_LCP, self.PPP_CONFREQ
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, ident, opts
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x20 + idx
            )
            self.wait_for_ppp_control_session(
                sid, self.PPP_LCP, self.PPP_CONFACK, ident=0x20 + idx
            )

            while True:
                _, ip_id, ip_opts = self.wait_for_ppp_control_session(
                    sid, self.PPP_IPCP, self.PPP_CONFREQ
                )
                ip_opt, rest = self.split_ppp_option(ip_opts, self.CI_IP_ADDR)
                if ip_opt and ip_opt[2:6] == socket.inet_aton(cip) and not rest:
                    self.send_ppp_control(
                        ac_mac, sid, self.PPP_IPCP, self.PPP_CONFACK, ip_id, ip_opts
                    )
                    break
                if rest:
                    self.send_ppp_control(
                        ac_mac, sid, self.PPP_IPCP, self.PPP_CONFREJ, ip_id, rest
                    )
                else:
                    nak_opt = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(
                        cip
                    )
                    self.send_ppp_control(
                        ac_mac, sid, self.PPP_IPCP, self.PPP_CONFNAK, ip_id, nak_opt
                    )
            peer_ip_opt = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(pip)
            self.send_ppp_control(
                ac_mac, sid, self.PPP_IPCP, self.PPP_CONFREQ, 0x30 + idx, peer_ip_opt
            )
            self.wait_for_ppp_control_session(
                sid, self.PPP_IPCP, self.PPP_CONFACK, ident=0x30 + idx
            )

            _, v6_id, v6_opts = self.wait_for_ppp_control_session(
                sid, self.PPP_IPV6CP, self.PPP_CONFREQ
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_IPV6CP, self.PPP_CONFACK, v6_id, v6_opts
            )
            peer_v6_opt = struct.pack("!BB", self.CI_IFACEID, 10) + bytes.fromhex(
                peer_iid_hex
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_IPV6CP, self.PPP_CONFREQ, 0x40 + idx, peer_v6_opt
            )
            self.wait_for_ppp_control_session(
                sid, self.PPP_IPV6CP, self.PPP_CONFACK, ident=0x40 + idx
            )

        # Force live reallocation of virtual_interfaces and clients pools while
        # early sessions remain OPENED with armed LCP echo timers.
        extra_clients = 150
        base_extra_hu = 0x70100
        for i in range(extra_clients):
            r = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=base_extra_hu + i,
            )
            self.assertEqual(r.retval, 0)

        all_clients = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
        self.assertEqual(len(all_clients), len(early_specs) + extra_clients)

        # Verify early sessions survive pool relocation: LCP Echo (both peer-initiated
        # and timer-wheel initiated), dual-stack forwarding, debug CLI, and live NCP
        # renegotiation must all execute without UAF/crash.
        for idx, (hu, ac_mac, sid, cip, pip, _) in enumerate(early_specs):
            c = self.wait_for_client_state(hu, 3, sid)
            self.assertEqual(str(c.ipv4_local), cip)
            self.assertEqual(str(c.ipv4_peer), pip)

            # Peer-initiated LCP Echo-Request -> Echo-Reply
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_LCP,
                9,
                0x50 + idx,
                struct.pack("!I", 0xCAFE0001 + idx),
            )
            _, rep_id, _ = self.wait_for_ppp_control_session(
                sid, self.PPP_LCP, 10, ident=0x50 + idx
            )
            self.assertEqual(rep_id, 0x50 + idx)

        # Trigger timer-wheel LCP Echo-Request on early session #0 and answer it.
        hu0, ac0, sid0, _, _, _ = early_specs[0]
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 10.5")
        self.sleep(0.05)
        _, echo_id0, _ = self.wait_for_ppp_control_session(sid0, self.PPP_LCP, 9)
        self.send_ppp_control(
            ac0, sid0, self.PPP_LCP, 10, echo_id0, struct.pack("!I", 0xBEEF0001)
        )

        # Dual-stack RX + TX forwarding on early session #0 after pool growth.
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac0,
                    sid0,
                    self.PPP_IP,
                    bytes(
                        IP(src="10.70.0.99", dst=self.pg0.remote_ip4) / Raw(b"grow-v4")
                    ),
                )
            ]
        )
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (p.haslayer(IP) and p[IP].src == "10.70.0.99"),
        )

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac0,
                    sid0,
                    self.PPP_IPV6,
                    bytes(
                        IPv6(src="2001:db8:70::99", dst=self.pg0.remote_ip6)
                        / Raw(b"grow-v6")
                    ),
                )
            ]
        )
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(IPv6) and p[IPv6].src == "2001:db8:70::99"
            ),
        )

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="198.51.100.70")
                / Raw(b"grow-tx4")
            ]
        )
        self.pg_start()
        tx4 = self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE)
                and p[PPPoE].sessionid == sid0
                and p.haslayer(PPP)
                and p[PPP].proto == self.PPP_IP
            ),
        )
        self.assertEqual(tx4[PPPoE].sessionid, sid0)

        # Live IPCP renegotiation on early session #0 after pool relocation.
        new_cip, new_pip = "10.70.0.22", "10.70.0.21"
        self.renegotiate_ncp_from_opened(
            ac0,
            sid0,
            self.PPP_IPCP,
            0x61,
            struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(new_pip),
            expected_opt_type=self.CI_IP_ADDR,
            expected_opt_value=socket.inet_aton(new_cip),
            nak_opt=struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(new_cip),
        )

        def _reneg_applied():
            d = self.wait_for_client_state(hu0, 3, sid0)
            return str(d.ipv4_local) == new_cip and str(d.ipv4_peer) == new_pip, d

        self.wait_for_condition(
            _reneg_applied, "early session #0 renegotiated IPv4 after live pool growth"
        )
        dbg = self.vapi.cli("show pppoe client debug")
        self.assertIn("lcp OPENED", dbg)
        self.assertIn("ipcp OPENED", dbg)

        # Clean teardown of all 152 clients with zero leaks.
        self.delete_all_clients()
        self.assertEqual(
            len(self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)), 0
        )

    def test_pppoe_conf_nak_loop_limit_and_atomic_validation(self):
        """Conf-Nak loop limit must trigger treat_as_reject after max_nak_loops and ignore malformed/wrong-ID Naks."""

        _, sid, ac_mac = self.establish_session()
        _, cur_id, cur_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(cur_opts, self.CI_MRU)
        self.assertTrue(mru_opt)
        initial_mru = struct.unpack("!H", mru_opt[2:4])[0]
        self.assertEqual(initial_mru, 1492)

        # 1. Wrong-ID Conf-Naks must be ignored and must not increment nak_loops.
        self.pg0.enable_capture()
        for i in range(6):
            wrong_id = (cur_id + 1 + i) & 0xFF
            if wrong_id == cur_id:
                wrong_id = (wrong_id + 1) & 0xFF
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_LCP,
                self.PPP_CONFNAK,
                wrong_id,
                struct.pack("!BBH", self.CI_MRU, 4, 1380),
            )
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_CONFREQ,
        )

        # 2. Malformed Conf-Nak (valid MRU=1350 followed by invalid Magic len=4)
        # must be rejected atomically without mutating MRU or incrementing nak_loops.
        bad_nak = struct.pack("!BBH", self.CI_MRU, 4, 1350) + struct.pack(
            "!BBH", 5, 4, 0x1234
        )
        self.pg0.enable_capture()
        for _ in range(6):
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFNAK, cur_id, bad_nak
            )
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_CONFREQ,
        )
        # Trigger a retransmit and verify MRU remained 1492 (never partially mutated to 1350).
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 3.5")
        self.sleep(0.05)
        _, retx_id, retx_opts = self.wait_for_ppp_control(
            self.PPP_LCP, self.PPP_CONFREQ
        )
        self.assertEqual(retx_id, cur_id)
        retx_mru_opt, _ = self.split_ppp_option(retx_opts, self.CI_MRU)
        self.assertTrue(retx_mru_opt)
        self.assertEqual(struct.unpack("!H", retx_mru_opt[2:4])[0], 1492)

        # 2b. Duplicate contradicting options in a single Conf-Nak (MRU 1380 -> 1492)
        # produce zero net configuration change and must be ignored without consuming
        # nak_loops or refreshing retransmit budget.
        noop_dup_nak = struct.pack("!BBH", self.CI_MRU, 4, 1380) + struct.pack(
            "!BBH", self.CI_MRU, 4, 1492
        )
        self.pg0.enable_capture()
        for _ in range(3):
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFNAK, cur_id, noop_dup_nak
            )
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_CONFREQ,
        )

        # 3. Five valid Conf-Naks must be adopted in sequence (nak_loops 0..4 -> 1..5).
        for step in range(5):
            proposed = 1480 - step * 10
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_LCP,
                self.PPP_CONFNAK,
                cur_id,
                struct.pack("!BBH", self.CI_MRU, 4, proposed),
            )
            _, cur_id, cur_opts = self.wait_for_ppp_control(
                self.PPP_LCP, self.PPP_CONFREQ
            )
            mru_opt, _ = self.split_ppp_option(cur_opts, self.CI_MRU)
            self.assertTrue(mru_opt, f"step {step} should still offer MRU")
            self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], proposed)

        # 4. Sixth valid Conf-Nak hits max_nak_loops (5) -> treat_as_reject drops MRU option.
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac,
            sid,
            self.PPP_LCP,
            self.PPP_CONFNAK,
            cur_id,
            struct.pack("!BBH", self.CI_MRU, 4, 1420),
        )
        _, cur_id, cur_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(cur_opts, self.CI_MRU)
        self.assertEqual(
            mru_opt, b"", "6th Conf-Nak must trigger treat_as_reject on MRU"
        )

        # Complete LCP OPENED so nak_loops and rnak_loops reset to 0.
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, cur_id, cur_opts
        )
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x31)
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x31)

        # 5. Peer sends 5 Conf-Reqs with illegal MRU=64 (<PPP_MIN_MRU=128) -> client sends 5 Conf-Naks,
        # then on the 6th Conf-Req rnak_loops>=5 switches to Conf-Rej.
        tiny_mru = struct.pack("!BBH", self.CI_MRU, 4, 64)
        reopen_req_id = None
        reopen_req_opts = None
        for step in range(5):
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x40 + step, tiny_mru
            )
            deadline = time.time() + 10
            got_nak = False
            while not got_nak or (step == 0 and reopen_req_id is None):
                rem = deadline - time.time()
                self.assertGreater(rem, 0, f"timed out on step {step}")
                pkt = self.pg0.wait_for_packet(
                    timeout=min(rem, 2.0),
                    filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP)
                    is None,
                )
                code, pid, popts = self.parse_ppp_control(pkt, self.PPP_LCP)
                if code == self.PPP_CONFNAK and pid == 0x40 + step:
                    self.assertEqual(struct.unpack("!H", popts[2:4])[0], 128)
                    got_nak = True
                elif code == self.PPP_CONFREQ:
                    reopen_req_id = pid
                    reopen_req_opts = popts

        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x45, tiny_mru
        )
        code, rep_id, rep_opts = self.wait_for_ppp_control(
            self.PPP_LCP, self.PPP_CONFREJ, ident=0x45
        )
        self.assertEqual(code, self.PPP_CONFREJ)
        self.assertEqual(rep_id, 0x45)
        self.assertEqual(rep_opts, tiny_mru)

        # Client sent a fresh Conf-Req (reopen_req_id, carrying Magic-Number) when leaving OPENED;
        # verify nak_loops was actually reset by OPENED by sending a valid Conf-Nak(Magic) and
        # confirming Magic-Number is rotated and kept (NOT dropped via treat_as_reject).
        self.assertIsNotNone(reopen_req_id)
        old_magic_opt, _ = self.split_ppp_option(reopen_req_opts, 5)
        self.assertEqual(len(old_magic_opt), 6)
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac,
            sid,
            self.PPP_LCP,
            self.PPP_CONFNAK,
            reopen_req_id,
            old_magic_opt,
        )
        _, next_id, next_opts = self.wait_for_ppp_control(
            self.PPP_LCP, self.PPP_CONFREQ
        )
        new_magic_opt, _ = self.split_ppp_option(next_opts, 5)
        self.assertEqual(
            len(new_magic_opt),
            6,
            "nak_loops must have been reset by OPENED (Magic-Number not rejected)",
        )
        self.assertNotEqual(new_magic_opt, old_magic_opt)
        self.assertNotEqual(next_id, reopen_req_id)

    def test_pppoe_conf_nak_no_progress_and_invalid_rej_terminates(self):
        """No-progress Conf-Nak, empty Conf-Rej, and non-subset Conf-Rej must not refresh retries."""

        _, sid, ac_mac = self.establish_session(session_id=0x5101)
        _, cur_id, cur_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)

        # Drive 5 valid Naks + 6th Nak (treat_as_reject drops MRU; only Magic remains).
        for step in range(6):
            proposed = 1480 - step * 8
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_LCP,
                self.PPP_CONFNAK,
                cur_id,
                struct.pack("!BBH", self.CI_MRU, 4, proposed),
            )
            _, cur_id, cur_opts = self.wait_for_ppp_control(
                self.PPP_LCP, self.PPP_CONFREQ
            )
        mru_opt, _ = self.split_ppp_option(cur_opts, self.CI_MRU)
        self.assertEqual(mru_opt, b"")

        # Spam no-progress responses on cur_id:
        # (a) repeated Conf-Nak on already-withdrawn MRU,
        # (b) empty Conf-Rej,
        # (c) non-subset Conf-Rej (MRU not in cur_opts, unknown opt 0x99, tampered Magic),
        # (d) Conf-Nak with unknown option 0x99.
        bad_replies = [
            (self.PPP_CONFNAK, struct.pack("!BBH", self.CI_MRU, 4, 1400)),
            (self.PPP_CONFREJ, b""),
            (self.PPP_CONFREJ, struct.pack("!BBH", self.CI_MRU, 4, 1400)),
            (self.PPP_CONFREJ, struct.pack("!BBH", 0x99, 4, 0x1234)),
            (self.PPP_CONFREJ, struct.pack("!BBI", 5, 6, 0xDEADBEEF)),
            (self.PPP_CONFNAK, struct.pack("!BBH", 0x99, 4, 0x5678)),
        ]
        self.pg0.enable_capture()
        for code, payload in bad_replies:
            self.send_ppp_control(ac_mac, sid, self.PPP_LCP, code, cur_id, payload)
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_CONFREQ,
        )

        # Keep poking with no-progress responses while advancing virtual clock: LCP must
        # exhaust its finite retransmit budget and tear down the session deterministically.
        for _ in range(12):
            for code, payload in bad_replies[:3]:
                self.send_ppp_control(ac_mac, sid, self.PPP_LCP, code, cur_id, payload)
            self.vapi.cli("set clock adjust 3.5")
            self.sleep(0.05)
            d = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            if d.client_state == 1 and d.session_id == 0:
                break

        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

    def test_pppoe_ipcp_renegotiation_addr_rejected_does_not_reinstall_old_addr(self):
        """IPCP renegotiation from OPENED rejecting CI_IP_ADDR must NOT reinstall the old /32 address."""

        pppox_sw_if, sid, ac_mac = self.establish_session(session_id=0x5201)
        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.31.0.2", peer_ip="10.31.0.1")

        def _v4_addrs():
            return [
                str(a.prefix)
                for a in self.vapi.ip_address_dump(
                    sw_if_index=pppox_sw_if, is_ipv6=False
                )
            ]

        self.wait_for_condition(
            lambda: ("10.31.0.2/32" in _v4_addrs(), _v4_addrs()),
            "initial IPCP local /32 installed",
        )

        # Peer initiates IPCP renegotiation and rejects our CI_IP_ADDR option; client sends
        # address-less Conf-Req which peer Acks. IPCP enters OPENED with peer_addr only.
        self.renegotiate_ncp_from_opened(
            ac_mac,
            sid,
            self.PPP_IPCP,
            0x79,
            struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton("10.31.0.9"),
            reject_opt_type=self.CI_IP_ADDR,
        )

        def _old_addr_gone_new_peer_up():
            addrs = _v4_addrs()
            has_peer = any(
                str(r.route.prefix) == "10.31.0.9/32"
                and any(p.sw_if_index == pppox_sw_if for p in r.route.paths)
                for r in self.vapi.ip_route_dump(0, False)
            )
            return ("10.31.0.2/32" not in addrs and has_peer), (addrs, has_peer)

        self.wait_for_condition(
            _old_addr_gone_new_peer_up,
            "old /32 local address was NOT reinstalled after CI_IP_ADDR rejection",
        )
        self.assertEqual(_v4_addrs(), [])

    def test_pppoe_ncp_renegotiation_cleans_old_routes_and_addresses(self):
        """Renegotiating IPCP and IPv6CP while OPENED must remove old peer/local routes cleanly."""

        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            add_default_route4=True,
            add_default_route6=True,
        )
        self.assertEqual(resp.retval, 0)
        pppox_sw_if = resp.pppox_sw_if_index

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        ac_mac = "02:00:00:00:00:33"
        sid = 0x3301
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid)

        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.30.0.2", peer_ip="10.30.0.1")
        self.negotiate_ipv6cp(ac_mac, sid)
        self.assert_ipv6cp_opened()

        def _has_v4_addr(ip_str):
            addrs = [
                str(a.prefix)
                for a in self.vapi.ip_address_dump(
                    sw_if_index=pppox_sw_if, is_ipv6=False
                )
            ]
            return f"{ip_str}/32" in addrs

        def _has_v4_route(prefix_str, nh_str):
            for r in self.vapi.ip_route_dump(0, False):
                if str(r.route.prefix) == prefix_str and any(
                    p.sw_if_index == pppox_sw_if and str(p.nh.address.ip4) == nh_str
                    for p in r.route.paths
                ):
                    return True
            return False

        def _has_v6_route(prefix_str, nh_str):
            for r in self.vapi.ip_route_dump(0, True):
                if str(r.route.prefix) == prefix_str and any(
                    p.sw_if_index == pppox_sw_if and str(p.nh.address.ip6) == nh_str
                    for p in r.route.paths
                ):
                    return True
            return False

        if_name = self.normalize_interface_name(
            self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].interface_name
        )

        def _has_v6_ll_peer(prefix_str):
            return prefix_str in self.get_ip6_ll_section(if_name)

        self.wait_for_condition(
            lambda: (
                _has_v4_addr("10.30.0.2")
                and _has_v4_route("10.30.0.1/32", "10.30.0.1")
                and _has_v4_route("0.0.0.0/0", "10.30.0.1")
                and _has_v6_ll_peer("fe80::200:0:0:1/128")
                and not _has_v6_route("fe80::200:0:0:1/128", "fe80::200:0:0:1")
                and _has_v6_route("::/0", "fe80::200:0:0:1"),
                None,
            ),
            "initial IPCP + IPv6CP addresses and scoped LL/default routes installed",
        )

        # Peer triggers IPCP renegotiation while OPENED with new peer IP and new client IP.
        self.renegotiate_ncp_from_opened(
            ac_mac,
            sid,
            self.PPP_IPCP,
            0x72,
            struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton("10.30.0.9"),
            expected_opt_type=self.CI_IP_ADDR,
            expected_opt_value=socket.inet_aton("10.30.0.12"),
            nak_opt=struct.pack("!BB", self.CI_IP_ADDR, 6)
            + socket.inet_aton("10.30.0.12"),
        )

        self.wait_for_condition(
            lambda: (
                not _has_v4_addr("10.30.0.2")
                and not _has_v4_route("10.30.0.1/32", "10.30.0.1")
                and not _has_v4_route("0.0.0.0/0", "10.30.0.1")
                and _has_v4_addr("10.30.0.12")
                and _has_v4_route("10.30.0.9/32", "10.30.0.9")
                and _has_v4_route("0.0.0.0/0", "10.30.0.9"),
                None,
            ),
            "IPCP renegotiation removed old IPv4 state and installed new IPv4 state",
        )

        # Peer triggers IPv6CP renegotiation while OPENED with new peer IID.
        new_peer_iid = bytes.fromhex("0200000000000099")
        self.renegotiate_ncp_from_opened(
            ac_mac,
            sid,
            self.PPP_IPV6CP,
            0x82,
            struct.pack("!BB", self.CI_IFACEID, 10) + new_peer_iid,
        )

        self.wait_for_condition(
            lambda: (
                not _has_v6_ll_peer("fe80::200:0:0:1/128")
                and not _has_v6_route("fe80::200:0:0:1/128", "fe80::200:0:0:1")
                and not _has_v6_route("::/0", "fe80::200:0:0:1")
                and _has_v6_ll_peer("fe80::200:0:0:99/128")
                and not _has_v6_route("fe80::200:0:0:99/128", "fe80::200:0:0:99")
                and _has_v6_route("::/0", "fe80::200:0:0:99"),
                None,
            ),
            "IPv6CP renegotiation updated scoped ip6-ll peer route and global default route cleanly",
        )

    def test_pppoe_ipv6cp_multi_session_same_peer_iid_isolation(self):
        """Multiple PPPoE sessions sharing peer fe80::1 must stay isolated in per-interface ip6-ll tables."""

        common_peer_iid = bytes.fromhex("0000000000000001")
        sessions = [
            (0x61001, 0x6101, "02:00:00:00:61:01", bytes.fromhex("0200000000001111")),
            (0x61002, 0x6102, "02:00:00:00:61:02", bytes.fromhex("0200000000002222")),
        ]
        sw_ifs = []
        if_names = []
        for hu, sid, ac_mac, local_iid in sessions:
            self.pg0.enable_capture()
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=hu,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(resp.retval, 0)
            sw_if = resp.pppox_sw_if_index
            sw_ifs.append(sw_if)
            if_names.append(
                self.normalize_interface_name(
                    self.vapi.sw_interface_dump(sw_if_index=sw_if)[0].interface_name
                )
            )
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, host_uniq=hu)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pads(ac_mac, sid, self.AC_NAME, host_uniq=hu)]
            )
            self.pg_start()
            self.wait_for_client_state(hu, 3, sid)

            # LCP + IPv6CP with identical peer IID fe80::1
            _, lcp_id, lcp_opts = self.wait_for_ppp_control_session(
                sid, self.PPP_LCP, self.PPP_CONFREQ
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, lcp_id, lcp_opts
            )
            self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x31)
            self.wait_for_ppp_control_session(
                sid, self.PPP_LCP, self.PPP_CONFACK, ident=0x31
            )

            deadline = time.time() + 10
            while True:
                rem = deadline - time.time()
                self.assertGreater(rem, 0)
                _, v6_id, v6_opts = self.wait_for_ppp_control_session(
                    sid, self.PPP_IPV6CP, self.PPP_CONFREQ, timeout=min(rem, 2.0)
                )
                if v6_opts == struct.pack("!BB", self.CI_IFACEID, 10) + local_iid:
                    self.send_ppp_control(
                        ac_mac, sid, self.PPP_IPV6CP, self.PPP_CONFACK, v6_id, v6_opts
                    )
                    break
                self.send_ppp_control(
                    ac_mac,
                    sid,
                    self.PPP_IPV6CP,
                    self.PPP_CONFNAK,
                    v6_id,
                    struct.pack("!BB", self.CI_IFACEID, 10) + local_iid,
                )
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_IPV6CP,
                self.PPP_CONFREQ,
                0x51,
                struct.pack("!BB", self.CI_IFACEID, 10) + common_peer_iid,
            )
            self.wait_for_ppp_control_session(
                sid, self.PPP_IPV6CP, self.PPP_CONFACK, ident=0x51
            )

        self.wait_for_condition(
            lambda: (
                "fe80::1/128" in self.get_ip6_ll_section(if_names[0])
                and "fe80::1/128" in self.get_ip6_ll_section(if_names[1]),
                (
                    self.get_ip6_ll_section(if_names[0]),
                    self.get_ip6_ll_section(if_names[1]),
                ),
            ),
            "both sessions have independent fe80::1/128 in their own ip6-ll table",
        )
        # Global IPv6 table 0 must NOT contain fe80::1/128.
        self.assertFalse(
            any(
                str(r.route.prefix) == "fe80::1/128"
                for r in self.vapi.ip_route_dump(0, True)
            ),
            "peer link-local /128 must not pollute global IPv6 FIB table 0",
        )

        # Tear down session 0 via PADT -> session 0's ip6-ll disappears while session 1's survives.
        self.pg0.add_stream([self.make_padt(sessions[0][2], sessions[0][1])])
        self.pg_start()
        self.wait_for_client_state(sessions[0][0], 1, 0)
        self.wait_for_condition(
            lambda: (
                "fe80::1/128" not in self.get_ip6_ll_section(if_names[0])
                and "fe80::1/128" in self.get_ip6_ll_section(if_names[1]),
                (
                    self.get_ip6_ll_section(if_names[0]),
                    self.get_ip6_ll_section(if_names[1]),
                ),
            ),
            "tearing down session 0 leaves session 1's fe80::1/128 intact",
        )

    def test_pppoe_default_mtu_1492_and_rfc4638_max_payload(self):
        """Default PPPoE MTU/MRU must be 1492; >1492 requires RFC 4638 PPP-Max-Payload and carrier headroom."""

        ac_mac = "02:00:00:00:00:46"

        # Case A: Unconfigured default negotiates MRU=1492 and installs L3 MTU=1492.
        pppox_sw_if, sid, _ = self.establish_session(ac_mac=ac_mac, session_id=0x4601)
        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(opts, self.CI_MRU)
        self.assertTrue(mru_opt)
        self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1492)
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, ident, opts)
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x41)
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x41)

        self.wait_for_condition(
            lambda: (
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0] == 1492,
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0],
            ),
            "unconfigured PPPoE session applies default MTU 1492",
        )
        self.assertIn("1492", self.vapi.cli("show pppoe client mtu"))
        self.delete_all_clients()

        # Case B: mtu=1500, mru=1500 with RFC 4638 PPP-Max-Payload=1500 echoed in PADO & PADS -> MTU 1500.
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            mtu=1500,
            mru=1500,
        )
        self.assertEqual(resp.retval, 0)
        pppox_sw_if = resp.pppox_sw_if_index

        padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        padi_tags = padi.getlayer(PPPoED_Tags)
        self.assertIsNotNone(padi_tags)
        self.assertTrue(
            any(
                t.tag_type == 0x0120 and t.tag_value == struct.pack("!H", 1500)
                for t in padi_tags.tag_list
            ),
            "PADI must advertise RFC 4638 PPP-Max-Payload=1500",
        )

        max_payload_tag = self.pppoe_tag(0x0120, struct.pack("!H", 1500))
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado(ac_mac, self.AC_NAME, extra_tags=[max_payload_tag])]
        )
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        padr_tags = padr.getlayer(PPPoED_Tags)
        self.assertTrue(
            any(
                t.tag_type == 0x0120 and t.tag_value == struct.pack("!H", 1500)
                for t in padr_tags.tag_list
            ),
            "PADR must echo negotiated PPP-Max-Payload=1500",
        )

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pads(ac_mac, 0x4602, self.AC_NAME, extra_tags=[max_payload_tag])]
        )
        self.pg_start()
        self.wait_for_client_session(0x4602)

        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(opts, self.CI_MRU)
        self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1500)
        self.send_ppp_control(
            ac_mac, 0x4602, self.PPP_LCP, self.PPP_CONFACK, ident, opts
        )
        self.send_ppp_control(
            ac_mac,
            0x4602,
            self.PPP_LCP,
            self.PPP_CONFREQ,
            0x42,
            struct.pack("!BBH", self.CI_MRU, 4, 1500),
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x42)

        self.wait_for_condition(
            lambda: (
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0] == 1500,
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0],
            ),
            "RFC 4638 confirmed PPP-Max-Payload=1500 raises interface MTU to 1500",
        )
        self.delete_all_clients()

        # Case C: mtu=1500, mru=1500 WITHOUT peer PPP-Max-Payload confirmation clamps to 1492.
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            mtu=1500,
            mru=1500,
        )
        pppox_sw_if = resp.pppox_sw_if_index
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, 0x4603, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(0x4603)

        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(opts, self.CI_MRU)
        self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1492)
        self.send_ppp_control(
            ac_mac, 0x4603, self.PPP_LCP, self.PPP_CONFACK, ident, opts
        )
        self.send_ppp_control(
            ac_mac,
            0x4603,
            self.PPP_LCP,
            self.PPP_CONFREQ,
            0x43,
            struct.pack("!BBH", self.CI_MRU, 4, 1500),
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x43)
        self.wait_for_condition(
            lambda: (
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0] == 1492,
                self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0],
            ),
            "unconfirmed PPP-Max-Payload clamps interface MTU to 1492",
        )
        self.delete_all_clients()

        # Case D: Access interface L3 MTU=1500 caps carrier payload at 1492 even if peer sends 0x0120=1500.
        orig_pg0_mtu = list(
            self.vapi.sw_interface_dump(sw_if_index=self.pg0.sw_if_index)[0].mtu
        )
        try:
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [1500, 0, 0, 0])
            self.pg0.enable_capture()
            resp = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
                mtu=1500,
                mru=1500,
            )
            pppox_sw_if = resp.pppox_sw_if_index
            padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            padi_tags = padi.getlayer(PPPoED_Tags)
            self.assertFalse(
                any(t.tag_type == 0x0120 for t in padi_tags.tag_list),
                "PADI must not request >1492 when access MTU is 1500",
            )
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pado(ac_mac, self.AC_NAME, extra_tags=[max_payload_tag])]
            )
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_pads(
                        ac_mac, 0x4604, self.AC_NAME, extra_tags=[max_payload_tag]
                    )
                ]
            )
            self.pg_start()
            self.wait_for_client_session(0x4604)

            _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
            mru_opt, _ = self.split_ppp_option(opts, self.CI_MRU)
            self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1492)
            self.send_ppp_control(
                ac_mac, 0x4604, self.PPP_LCP, self.PPP_CONFACK, ident, opts
            )
            self.send_ppp_control(ac_mac, 0x4604, self.PPP_LCP, self.PPP_CONFREQ, 0x44)
            self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x44)
            self.wait_for_condition(
                lambda: (
                    self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0]
                    == 1492,
                    self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].mtu[0],
                ),
                "access interface MTU=1500 enforces 1492 carrier cap",
            )
        finally:
            self.delete_all_clients()
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)

    def test_pppoe_ipv6cp_ip6_link_ownership_and_restore(self):
        """IPv6CP manages link-local via ip6_link (/128), disabling only if plugin enabled it and restoring pre-existing LL otherwise."""

        # Scenario A: Plugin enables ip6_link on IPv6CP up and disables it on PADT teardown.
        pppox_sw_if, sid, ac_mac = self.establish_session(session_id=0x5501)
        if_name = self.normalize_interface_name(
            self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].interface_name
        )
        self.assertIn("IP6 disabled", self.vapi.cli(f"show ip6 interface {if_name}"))

        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipv6cp(ac_mac, sid)
        self.assert_ipv6cp_opened()

        def _ip6_link_active():
            out = self.vapi.cli(f"show ip6 interface {if_name}")
            c = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            ll = str(c.ipv6cp_local)
            return (
                "IP6 disabled" not in out and ll.startswith("fe80:") and ll in out
            ), (
                ll,
                out,
            )

        ll_addr, _ = self.wait_for_condition(
            _ip6_link_active,
            "IPv6CP installs negotiated link-local address via ip6_link",
        )
        # Ensure no stray /64 link-local address was added via ip6_add_del_interface_address.
        v6_addrs = self.vapi.ip_address_dump(sw_if_index=pppox_sw_if, is_ipv6=True)
        self.assertFalse(
            any(
                str(a.prefix).startswith("fe80:") and a.prefix.prefixlen == 64
                for a in v6_addrs
            ),
            f"unexpected /64 link-local interface address: {v6_addrs}",
        )

        self.pg0.add_stream([self.make_padt(ac_mac, sid)])
        self.pg_start()
        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)
        self.wait_for_condition(
            lambda: (
                "IP6 disabled" in self.vapi.cli(f"show ip6 interface {if_name}"),
                self.vapi.cli(f"show ip6 interface {if_name}"),
            ),
            "PADT disables plugin-owned ip6_link cleanly",
        )
        self.delete_all_clients()

        # Scenario B: External IPv6 ownership across (B1) direct delete without IPv6CP,
        # (B2) PADT + delete, and (B3) delete + interface reuse; operator release drops to disabled.
        pppox_sw_if = self.add_client()
        if_name = self.normalize_interface_name(
            self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].interface_name
        )
        self.vapi.sw_interface_ip6_enable_disable(sw_if_index=pppox_sw_if, enable=True)
        try:
            pre_out = self.vapi.cli(f"show ip6 interface {if_name}")
            self.assertNotIn("IP6 disabled", pre_out)
            prev_ll = None
            for tok in pre_out.split():
                if tok.startswith("fe80::"):
                    prev_ll = tok.rstrip(",")
                    break
            self.assertIsNotNone(
                prev_ll, f"failed to parse pre-existing link-local: {pre_out}"
            )

            # B1: Direct delete WITHOUT IPv6CP must preserve external ip6_link ref & prev_ll.
            self.delete_all_clients()
            after_b1 = self.vapi.cli(f"show ip6 interface {if_name}")
            self.assertNotIn("IP6 disabled", after_b1)
            self.assertIn(prev_ll, after_b1)

            # B2: Reuse the same pppox interface, run IPv6CP -> PADT -> delete; external IPv6 preserved.
            pppox_sw_if2 = self.add_client()
            self.assertEqual(pppox_sw_if2, pppox_sw_if)
            self.establish_session(
                pppox_sw_if_index=pppox_sw_if2, ac_mac=ac_mac, session_id=0x5502
            )
            self.negotiate_lcp(ac_mac, 0x5502)
            forced_iid = bytes.fromhex("020000000000cafe")
            deadline = time.time() + 10
            while True:
                rem = deadline - time.time()
                self.assertGreater(rem, 0, "timed out negotiating IPv6CP local IID")
                _, v6_id, v6_opts = self.wait_for_ppp_control(
                    self.PPP_IPV6CP, self.PPP_CONFREQ, timeout=min(rem, 2.0)
                )
                if v6_opts == struct.pack("!BB", self.CI_IFACEID, 10) + forced_iid:
                    self.send_ppp_control(
                        ac_mac,
                        0x5502,
                        self.PPP_IPV6CP,
                        self.PPP_CONFACK,
                        v6_id,
                        v6_opts,
                    )
                    break
                self.send_ppp_control(
                    ac_mac,
                    0x5502,
                    self.PPP_IPV6CP,
                    self.PPP_CONFNAK,
                    v6_id,
                    struct.pack("!BB", self.CI_IFACEID, 10) + forced_iid,
                )
            self.send_ppp_control(
                ac_mac,
                0x5502,
                self.PPP_IPV6CP,
                self.PPP_CONFREQ,
                0x52,
                struct.pack("!BB", self.CI_IFACEID, 10)
                + bytes.fromhex("0200000000000002"),
            )
            self.wait_for_ppp_control(self.PPP_IPV6CP, self.PPP_CONFACK, ident=0x52)

            self.wait_for_condition(
                lambda: (
                    "fe80::200:0:0:cafe"
                    in self.vapi.cli(f"show ip6 interface {if_name}"),
                    self.vapi.cli(f"show ip6 interface {if_name}"),
                ),
                "IPv6CP updates pre-enabled ip6_link to negotiated link-local",
            )

            self.pg0.add_stream([self.make_padt(ac_mac, 0x5502)])
            self.pg_start()
            self.wait_for_client_state(self.HOST_UNIQ, 1, 0)
            self.wait_for_condition(
                lambda: (
                    "IP6 disabled" not in self.vapi.cli(f"show ip6 interface {if_name}")
                    and prev_ll in self.vapi.cli(f"show ip6 interface {if_name}"),
                    self.vapi.cli(f"show ip6 interface {if_name}"),
                ),
                "PADT keeps operator-enabled ip6_link up and restores previous link-local",
            )
            self.delete_all_clients()
            after_b2 = self.vapi.cli(f"show ip6 interface {if_name}")
            self.assertNotIn("IP6 disabled", after_b2)
            self.assertIn(prev_ll, after_b2)

            # B3: Reuse again -> active IPv6CP -> direct delete without prior PADT -> prev_ll restored.
            pppox_sw_if3 = self.add_client()
            self.assertEqual(pppox_sw_if3, pppox_sw_if)
            self.establish_session(
                pppox_sw_if_index=pppox_sw_if3, ac_mac=ac_mac, session_id=0x5503
            )
            self.negotiate_lcp(ac_mac, 0x5503)
            self.negotiate_ipv6cp(ac_mac, 0x5503)
            self.assert_ipv6cp_opened()
            self.delete_all_clients()
            after_b3 = self.vapi.cli(f"show ip6 interface {if_name}")
            self.assertNotIn("IP6 disabled", after_b3)
            self.assertIn(prev_ll, after_b3)
        finally:
            self.delete_all_clients()
            # Re-allocate to unhide the recycled pppox interface so the binary
            # API accepts disabling the operator's external ip6_link reference.
            reacquired = self.add_client()
            if reacquired == pppox_sw_if and "IP6 disabled" not in self.vapi.cli(
                f"show ip6 interface {if_name}"
            ):
                self.vapi.sw_interface_ip6_enable_disable(
                    sw_if_index=pppox_sw_if, enable=False
                )
            # Releasing the operator's single external ref must now drop ip6_link cleanly to disabled.
            self.assertEqual(reacquired, pppox_sw_if)
            self.assertIn(
                "IP6 disabled", self.vapi.cli(f"show ip6 interface {if_name}")
            )
            self.delete_all_clients()

    def test_pppoe_pap_and_chap_id_validation_and_timeouts(self):
        """PAP/CHAP must enforce transaction ID validation and close with AUTH_FAIL (5) on timeout."""

        self.vapi.cli("set pppoe client backoff-jitter 0")
        ac_mac = "02:00:00:00:00:A1"

        def _bring_up_auth(sid, auth_opt, our_ident):
            self.delete_all_clients()
            pppox_sw_if = self.add_client()
            self.pg0.enable_capture()
            self.set_client_auth(pppox_sw_if, self.AUTH_USERNAME, self.AUTH_PASSWORD)
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
            self.pg_start()
            self.wait_for_client_session(sid)

            _, lcp_id, lcp_opts = self.wait_for_ppp_control(
                self.PPP_LCP, self.PPP_CONFREQ
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, lcp_id, lcp_opts
            )
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, our_ident, auth_opt
            )
            self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=our_ident)

        # A. PAP: wrong-ID ACK/NAK ignored; exhausting 10 retries times out with AUTH_FAIL (5).
        pap_opt = struct.pack("!BBH", self.CI_AUTHTYPE, 4, self.PPP_PAP)
        _bring_up_auth(0xA101, pap_opt, 0x11)
        _, pap_id, _ = self.wait_for_ppp_control(self.PPP_PAP, 1)
        wrong_pap_id = (pap_id + 5) & 0xFF
        self.pg0.enable_capture()
        self.send_ppp_control(ac_mac, 0xA101, self.PPP_PAP, 2, wrong_pap_id, b"\x02ok")
        self.send_ppp_control(ac_mac, 0xA101, self.PPP_PAP, 3, wrong_pap_id, b"\x03bad")
        self.pg0.assert_nothing_captured(
            timeout=0.25,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_IPCP) is None
            and (
                self.parse_ppp_control(p, self.PPP_LCP) is None
                or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_TERMREQ
            ),
        )
        # 9 more retries (total 10), then 10th timeout triggers LCP Term-Req.
        for expected_id in range(2, 11):
            self.pg0.enable_capture()
            self.vapi.cli("set clock adjust 3.05")
            self.sleep(0.05)
            _, rid, _ = self.wait_for_ppp_control(self.PPP_PAP, 1)
            self.assertEqual(rid, expected_id)
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 3.5")
        self.sleep(0.05)
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, 0xA101, self.PPP_LCP, self.PPP_TERMACK, term_id)
        self.wait_for_condition(
            lambda: (
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].last_disconnect_reason
                == 5,
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0],
            ),
            "PAP retry exhaustion records AUTH_FAIL (5)",
        )

        # B. CHAP: unsolicited Success before Challenge ignored; initial Challenge timeout -> AUTH_FAIL (5).
        chap_opt = struct.pack("!BBHB", self.CI_AUTHTYPE, 5, self.PPP_CHAP, 5)
        _bring_up_auth(0xA102, chap_opt, 0x12)
        self.pg0.enable_capture()
        self.send_ppp_control(ac_mac, 0xA102, self.PPP_CHAP, 3, 1, b"fake")
        self.pg0.assert_nothing_captured(
            timeout=0.25,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_IPCP) is None,
        )
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 16.0")
        self.sleep(0.05)
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, 0xA102, self.PPP_LCP, self.PPP_TERMACK, term_id)
        self.wait_for_condition(
            lambda: (
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].last_disconnect_reason
                == 5,
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0],
            ),
            "CHAP missing-Challenge timeout records AUTH_FAIL (5)",
        )

        # C. CHAP: wrong-ID Success/Failure ignored after Response; Result timeout -> AUTH_FAIL (5).
        _bring_up_auth(0xA103, chap_opt, 0x13)
        chal = (
            struct.pack("!BBH", 1, 0x55, 4 + 1 + 8 + 4)
            + bytes([8])
            + b"12345678"
            + b"bras"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, 0xA103, self.PPP_CHAP, chal)]
        )
        self.pg_start()
        self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=0x55)
        self.pg0.enable_capture()
        self.send_ppp_control(ac_mac, 0xA103, self.PPP_CHAP, 3, 0x56, b"wrong")
        self.send_ppp_control(ac_mac, 0xA103, self.PPP_CHAP, 4, 0x57, b"wrong")
        self.pg0.assert_nothing_captured(
            timeout=0.25,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_IPCP) is None
            and (
                self.parse_ppp_control(p, self.PPP_LCP) is None
                or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_TERMREQ
            ),
        )
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 16.0")
        self.sleep(0.05)
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, 0xA103, self.PPP_LCP, self.PPP_TERMACK, term_id)
        self.wait_for_condition(
            lambda: (
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].last_disconnect_reason
                == 5,
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0],
            ),
            "CHAP Response->Result timeout records AUTH_FAIL (5)",
        )

        # D. CHAP runtime re-authentication timeout in PHASE_NETWORK -> AUTH_FAIL (5).
        _bring_up_auth(0xA104, chap_opt, 0x14)
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, 0xA104, self.PPP_CHAP, chal)]
        )
        self.pg_start()
        self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=0x55)
        self.send_ppp_control(ac_mac, 0xA104, self.PPP_CHAP, 3, 0x55, b"ok")
        self.negotiate_ipcp(ac_mac, 0xA104, client_ip="10.99.0.2", peer_ip="10.99.0.1")

        re_chal = (
            struct.pack("!BBH", 1, 0x66, 4 + 1 + 8 + 6)
            + bytes([8])
            + b"abcdefgh"
            + b"reauth"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_ppp_session_packet(ac_mac, 0xA104, self.PPP_CHAP, re_chal)]
        )
        self.pg_start()
        self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=0x66)
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 16.0")
        self.sleep(0.05)
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, 0xA104, self.PPP_LCP, self.PPP_TERMACK, term_id)
        self.wait_for_condition(
            lambda: (
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].last_disconnect_reason
                == 5,
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0],
            ),
            "CHAP re-auth timeout in NETWORK phase records AUTH_FAIL (5)",
        )

    def test_pppoe_chained_buffer_discovery_and_ppp_control(self):
        """Multi-segment (>2048B) Discovery PADO/PADS and PPP control frames must be linearized cleanly."""

        pppox_sw_if = self.add_client()
        self.pg0.enable_capture()
        self.set_client_auth(pppox_sw_if, self.AUTH_USERNAME, self.AUTH_PASSWORD)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        ac_mac = "02:00:00:00:00:C1"
        sid = 0xC101
        # Place a 2080B Vendor-Specific TLV (0x0105) ahead of Host-Uniq/AC-Name/AC-Cookie
        # so the essential discovery tags live strictly in the 2nd vlib_buffer_t segment.
        pad_tag = self.pppoe_tag(0x0105, b"\xab" * 2080)
        tail_tags = b"".join(
            [
                pad_tag,
                self.pppoe_tag(0x0101, b""),
                self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big")),
                self.pppoe_tag(0x0102, b"chained-ac"),
                self.pppoe_tag(0x0104, b"ck-chain"),
            ]
        )
        chained_pado = (
            Ether(dst=self.pg0.local_mac, src=ac_mac)
            / PPPoED(code=0x07, sessionid=0)
            / Raw(tail_tags)
        )
        self.assertGreater(len(bytes(chained_pado)), 2100)

        self.pg0.enable_capture()
        self.pg0.add_stream([chained_pado])
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        padr_tags = padr.getlayer(PPPoED_Tags)
        self.assertTrue(
            any(
                t.tag_type == 0x0104 and t.tag_value == b"ck-chain"
                for t in padr_tags.tag_list
            ),
            "PADR must echo AC-Cookie extracted from 2nd buffer segment",
        )

        chained_pads = (
            Ether(dst=self.pg0.local_mac, src=ac_mac)
            / PPPoED(code=0x65, sessionid=sid)
            / Raw(tail_tags)
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([chained_pads])
        self.pg_start()
        self.wait_for_client_session(sid)

        self.negotiate_lcp_and_chap_md5(
            ac_mac, sid, self.AUTH_USERNAME, self.AUTH_PASSWORD
        )

        # 1. Default 1492B session: max valid LCP Echo-Request has 1488B body
        # (4B LCP header + 1488B body = 1492B) and must be echoed verbatim.
        full_pattern_1492 = bytes(((i * 73) & 0xFF) for i in range(1484))
        max_echo_1492_body = struct.pack("!I", 0xCAFEBABE) + full_pattern_1492
        max_echo_1492 = self.make_ppp_session_packet(
            ac_mac,
            sid,
            self.PPP_LCP,
            self.ppp_control_payload(9, 0x7D, max_echo_1492_body),
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([max_echo_1492])
        self.pg_start()
        _, rep_id, rep_body = self.wait_for_ppp_control(self.PPP_LCP, 10, ident=0x7D)
        self.assertEqual(rep_id, 0x7D)
        self.assertEqual(len(rep_body), len(max_echo_1492_body))
        self.assertEqual(rep_body[4:], full_pattern_1492)

        # 2. 1493B total LCP Echo-Request (1489B body) exceeds the 1492B default
        # session effective TX cap by 1 byte and must be dropped cleanly.
        over_by_1_body = struct.pack("!I", 0xCAFEBABE) + (b"X" * 1485)
        over_by_1_echo = self.make_ppp_session_packet(
            ac_mac,
            sid,
            self.PPP_LCP,
            self.ppp_control_payload(9, 0x7C, over_by_1_body),
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([over_by_1_echo])
        self.pg_start()
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != 10,
        )

        # 3. Oversized >2150B chained LCP Echo-Request exceeds session cap:
        # must be dropped cleanly instead of emitting a silently truncated Echo-Reply.
        oversized_echo_body = struct.pack("!I", 0xCAFEBABE) + (b"E" * 2150)
        oversized_echo = self.make_ppp_session_packet(
            ac_mac,
            sid,
            self.PPP_LCP,
            self.ppp_control_payload(9, 0x7E, oversized_echo_body),
        )
        self.assertGreater(len(bytes(oversized_echo)), 2160)
        self.pg0.enable_capture()
        self.pg0.add_stream([oversized_echo])
        self.pg_start()
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != 10,
        )

        # 4. RFC 4638 + LCP 1500 session: 1496B body (1500B total LCP) must echo
        # completely, while 1497B body (1501B total) must be dropped.
        self.delete_all_clients()
        orig_pg0_mtu = list(
            self.vapi.sw_interface_dump(sw_if_index=self.pg0.sw_if_index)[0].mtu
        )
        self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [1508, 0, 0, 0])
        try:
            max_payload_1500 = self.pppoe_tag(0x0120, struct.pack("!H", 1500))
            ac_mac2 = "02:00:00:00:00:7C"
            sid2 = 0x7B02
            self.pg0.enable_capture()
            r2 = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
                mtu=1500,
                mru=1500,
            )
            self.assertEqual(r2.retval, 0)
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pado(ac_mac2, self.AC_NAME, extra_tags=[max_payload_1500])]
            )
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_pads(
                        ac_mac2, sid2, self.AC_NAME, extra_tags=[max_payload_1500]
                    )
                ]
            )
            self.pg_start()
            self.wait_for_client_session(sid2)
            self.negotiate_lcp_and_chap_md5(
                ac_mac2, sid2, self.AUTH_USERNAME, self.AUTH_PASSWORD, our_mru=1500
            )

            full_pattern_1500 = bytes(((i * 53) & 0xFF) for i in range(1492))
            max_echo_1500_body = struct.pack("!I", 0xDEADBEEF) + full_pattern_1500
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac2,
                        sid2,
                        self.PPP_LCP,
                        self.ppp_control_payload(9, 0x7F, max_echo_1500_body),
                    )
                ]
            )
            self.pg_start()
            _, rep_id2, rep_body2 = self.wait_for_ppp_control(
                self.PPP_LCP, 10, ident=0x7F
            )
            self.assertEqual(rep_id2, 0x7F)
            self.assertEqual(len(rep_body2), len(max_echo_1500_body))
            self.assertEqual(rep_body2[4:], full_pattern_1500)

            over_1500_body = struct.pack("!I", 0xDEADBEEF) + (b"Y" * 1493)
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [
                    self.make_ppp_session_packet(
                        ac_mac2,
                        sid2,
                        self.PPP_LCP,
                        self.ppp_control_payload(9, 0x80, over_1500_body),
                    )
                ]
            )
            self.pg_start()
            self.pg0.assert_nothing_captured(
                timeout=0.3,
                filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
                or self.parse_ppp_control(p, self.PPP_LCP)[0] != 10,
            )
        finally:
            self.delete_all_clients()
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)

    def test_pppoe_multi_service_name_pado_matching(self):
        """A PADO advertising multiple Service-Name tags must match any offered entry, not only the last."""

        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            service_name="fiber-vip",
        )
        self.assertEqual(resp.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        ac_mac = "02:00:00:00:00:D1"
        # Negative case: multiple Service-Name tags, none matching "fiber-vip".
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    ac_mac,
                    self.AC_NAME,
                    service_name=b"other-a",
                    extra_tags=[self.pppoe_tag(0x0101, b"other-b")],
                )
            ]
        )
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=0.3, filter_out_fn=self.is_not_padr)

        # Positive case: target "fiber-vip" appears in the middle, followed by another Service-Name.
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pado(
                    ac_mac,
                    self.AC_NAME,
                    service_name=b"other-first",
                    extra_tags=[
                        self.pppoe_tag(0x0101, b"fiber-vip"),
                        self.pppoe_tag(0x0101, b"trailing-other"),
                    ],
                )
            ]
        )
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        padr_tags = padr.getlayer(PPPoED_Tags)
        self.assertTrue(
            any(
                t.tag_type == 0x0101 and t.tag_value == b"fiber-vip"
                for t in padr_tags.tag_list
            ),
            "PADR must request the matched Service-Name fiber-vip",
        )

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac,
                    0xD101,
                    self.AC_NAME,
                    service_name=b"fiber-vip",
                )
            ]
        )
        self.pg_start()
        self.wait_for_client_session(0xD101)

    def test_pppoe_lcp_echo_seq_correlation_reconnect_and_magic_loopback(self):
        """LCP Echo-Reply must correlate with in-flight IDs, auto-redial after timeout, and close on magic loopback."""

        # Part A: Unsolicited / wrong-ID Echo-Reply does not reset echo_pending; timeout auto-reconnects.
        _, sid, ac_mac = self.establish_session(session_id=0xE101)
        self.vapi.pppoeclient_set_options(pppoeclient_index=0, rediscovery_cooldown=2)
        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipcp(ac_mac, sid)

        # Unsolicited Echo-Reply when echo_pending == 0 must be ignored harmlessly.
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, 10, 1, struct.pack("!I", 0x11223344)
        )

        # Send 5 Echo-Requests and answer each with a WRONG sequence ID (id + 50).
        for _ in range(5):
            self.pg0.enable_capture()
            self.vapi.cli("set clock adjust 10.5")
            self.sleep(0.05)
            _, eid, _ = self.wait_for_ppp_control(self.PPP_LCP, 9)
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_LCP,
                10,
                (eid + 50) & 0xFF,
                struct.pack("!I", 0x11223344),
            )

        # 6th tick must hit echo_pending >= 5 and emit Term-Req despite wrong-ID replies.
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 10.5")
        self.sleep(0.05)
        _, term_id, _ = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_TERMREQ)
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_TERMACK, term_id)

        self.wait_for_condition(
            lambda: (
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].client_state
                == 1
                and self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].last_disconnect_reason
                == 2,
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0],
            ),
            "wrong-ID Echo-Replies did not prevent ECHO_TIMEOUT (2)",
        )

        # After rediscovery_cooldown (2s), client automatically emits a fresh PADI.
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 3.0")
        self.sleep(0.1)
        padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.assertEqual(padi[PPPoED].code, 0x09)
        self.delete_all_clients()

        # Part B: Magic-Number loopback detection closes LCP after 10 looped Conf-Reqs.
        _, sid2, ac_mac2 = self.establish_session(
            ac_mac="02:00:00:00:00:e2", session_id=0xE102
        )
        _, _, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        magic_opt, _ = self.split_ppp_option(opts, 5)
        self.assertEqual(
            len(magic_opt), 6, "client LCP Conf-Req must carry Magic-Number"
        )

        for step in range(9):
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac2, sid2, self.PPP_LCP, self.PPP_CONFREQ, 0x80 + step, magic_opt
            )
            expected_code = self.PPP_CONFNAK if step < 5 else self.PPP_CONFREJ
            self.wait_for_ppp_control(self.PPP_LCP, expected_code, ident=0x80 + step)

        # 10th looped Conf-Req crosses PPP_LCP_DEF_LOOPBACK_FAIL -> LCP Term-Req("Loopback detected").
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac2, sid2, self.PPP_LCP, self.PPP_CONFREQ, 0x89, magic_opt
        )
        _, term_id, term_reason = self.wait_for_ppp_control(
            self.PPP_LCP, self.PPP_TERMREQ
        )
        self.assertIn(b"Loopback detected", term_reason)
        self.send_ppp_control(ac_mac2, sid2, self.PPP_LCP, self.PPP_TERMACK, term_id)
        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

    def test_pppoe_control_history_api_64b_truncation_boundary(self):
        """64-byte API string fields hold 63 chars + NUL, so 63B is untruncated while 64B and 65B set truncated=True."""

        pppox_sw_if = self.add_client()
        self.pg0.enable_capture()
        self.set_client_auth(pppox_sw_if, self.AUTH_USERNAME, self.AUTH_PASSWORD)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # Use a non-matching AC-Name filter so injected PADOs are recorded in client 0
        # control history while keeping the client in DISCOVERY.
        self.vapi.pppoeclient_set_options(
            pppoeclient_index=0, configured_ac_name="never-match"
        )

        cases = [
            (63, "A", "S", False),
            (64, "B", "T", True),
            (65, "C", "U", True),
        ]
        for idx, (length, ac_ch, svc_ch, expect_trunc) in enumerate(cases):
            ac_bytes = (ac_ch * length).encode("ascii")
            svc_bytes = (svc_ch * length).encode("ascii")
            self.pg0.add_stream(
                [
                    self.make_pado(
                        f"02:00:00:00:64:{idx:02x}",
                        ac_bytes,
                        service_name=svc_bytes,
                    )
                ]
            )
            self.pg_start()

        def _three_events():
            ev = self.dump_control_history(pppoeclient_index=0)
            return len(ev) >= 3, ev

        events = self.wait_for_condition(
            _three_events, "all 3 boundary PADO events recorded in control history"
        )
        tail = events[-3:]
        for ev, (length, ac_ch, svc_ch, expect_trunc) in zip(tail, cases):
            ac_str = self.normalize_api_string(ev.ac_name)
            svc_str = self.normalize_api_string(ev.service_name)
            expected_len = min(length, 63)
            self.assertEqual(ac_str, ac_ch * expected_len)
            self.assertEqual(svc_str, svc_ch * expected_len)
            self.assertEqual(
                bool(ev.ac_name_truncated),
                expect_trunc,
                f"ac_name length {length} truncated mismatch",
            )
            self.assertEqual(
                bool(ev.service_name_truncated),
                expect_trunc,
                f"service_name length {length} truncated mismatch",
            )

    def test_pppoe_exponential_backoff_ladder_timing(self):
        """Auth-failure rediscovery backoff must actually wait 30/60/120/240/300/300 seconds with jitter=0."""

        self.vapi.cli("set pppoe client backoff-jitter 0")
        self.establish_session(session_id=0xB001)

        expected_delays = [30, 60, 120, 240, 300, 300]
        for attempt, delay in enumerate(expected_delays, start=1):
            self.pg0.enable_capture()
            self.vapi.cli("test pppoe client inject-auth-fail 0")
            c = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
            self.assertEqual(c.consecutive_auth_failures, attempt)
            self.assertEqual(c.last_disconnect_reason, 5)

            # Just before the deadline (delay - 2s): no PADI may be emitted yet.
            self.vapi.cli(f"set clock adjust {delay - 2.0}")
            self.sleep(0.1)
            self.pg0.assert_nothing_captured(
                timeout=0.2, filter_out_fn=self.is_not_padi
            )

            # Crossing the deadline (+3s): PADI must be emitted promptly.
            self.vapi.cli("set clock adjust 3.0")
            self.sleep(0.1)
            padi = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.assertEqual(padi[PPPoED].code, 0x09)

        self.vapi.cli("clear pppoe client backoff 0")
        c = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
        self.assertEqual(c.consecutive_auth_failures, 0)

    def test_pppoe_timer_wheel_batch_expiry_and_slot_reuse(self):
        """Timer wheel must handle simultaneous batch expiry and delete+immediate-slot-reuse without stale fires."""

        # Part A: 12 clients created back-to-back expire together in one clock advance.
        batch_n = 12
        base_hu = 0x81000
        self.pg0.enable_capture()
        for i in range(batch_n):
            r = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=base_hu + i,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
            )
            self.assertEqual(r.retval, 0)

        # Drain initial PADIs, then advance clock past PADI retransmit interval so all 12 expire together.
        self.sleep(0.2)
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 6.0")
        self.sleep(0.2)

        seen_hus = set()
        deadline = time.time() + 5
        while len(seen_hus) < batch_n and time.time() < deadline:
            try:
                pkt = self.pg0.wait_for_packet(
                    timeout=1, filter_out_fn=self.is_not_padi
                )
            except CaptureTimeoutError:
                break
            tags = pkt.getlayer(PPPoED_Tags)
            if tags:
                for t in tags.tag_list:
                    if t.tag_type == 0x0103 and len(t.tag_value) == 4:
                        seen_hus.add(int.from_bytes(t.tag_value, "big"))
        self.assertEqual(
            seen_hus,
            {base_hu + i for i in range(batch_n)},
            "all 12 clients must retransmit PADI in batch expiry",
        )
        self.delete_all_clients()

        # Part B: Delete a client with an armed timer and immediately reuse pool slot 0.
        old_hu = 0x88001
        new_hu = 0x88002
        self.pg0.enable_capture()
        r_old = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=old_hu,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(r_old.retval, 0)
        old_idx = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
            0
        ].pppoeclient_index
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # Delete old client while its PADI timer is armed, immediately add new client reusing slot.
        r_del = self.vapi.pppoeclient_add_del(
            is_add=False,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=old_hu,
        )
        self.assertEqual(r_del.retval, 0)

        self.pg0.enable_capture()
        r_new = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=new_hu,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(r_new.retval, 0)
        new_idx = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
            0
        ].pppoeclient_index
        self.assertEqual(
            new_idx, old_idx, "new client must reuse the exact freed pool slot"
        )
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # Enable capture BEFORE advancing clock past old timer expiry and inspect
        # ALL captured PADIs in the window to ensure ZERO stale old_hu PADIs fire.
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 2.5")
        self.sleep(0.1)
        padis = [self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)]
        try:
            while True:
                padis.append(
                    self.pg0.wait_for_packet(
                        timeout=0.3, filter_out_fn=self.is_not_padi
                    )
                )
        except CaptureTimeoutError:
            pass
        for padi_pkt in padis:
            hu_tags = [
                int.from_bytes(t.tag_value, "big")
                for t in padi_pkt.getlayer(PPPoED_Tags).tag_list
                if t.tag_type == 0x0103 and len(t.tag_value) == 4
            ]
            self.assertEqual(
                hu_tags,
                [new_hu],
                f"stale old_hu PADI leaked across reused slot: {hu_tags}",
            )

        ac_mac = "02:00:00:00:88:02"
        sid = 0x8802
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, host_uniq=new_hu)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pads(ac_mac, sid, self.AC_NAME, host_uniq=new_hu)]
        )
        self.pg_start()
        self.wait_for_client_state(new_hu, 3, sid)
        self.negotiate_lcp(ac_mac, sid)
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.88.2.2", peer_ip="10.88.2.1")
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 5.0")
        self.sleep(0.1)
        self.pg0.assert_nothing_captured(timeout=0.2, filter_out_fn=self.is_not_padi)
        self.assertEqual(
            self.wait_for_client_state(new_hu, 3, sid).client_state,
            3,
        )

    def test_pppoe_md5_block_boundary_vectors(self):
        """Verify CHAP-MD5 via vnet crypto across 55/56/63/64/65/128/129-byte total MD5 input lengths."""

        ac_mac = "02:00:00:00:00:96"
        pppox_sw_if = self.add_client()

        # Total MD5 input = 1 (chap_id) + len(secret) + len(challenge).
        # Exercise every critical MD5 64-byte block / 56-byte padding boundary.
        secret_len = 24
        secret = "K" * secret_len
        self.pg0.enable_capture()
        self.set_client_auth(pppox_sw_if, "md5user", secret)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        sid = 0x9601
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid)

        _, ident, opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, ident, opts)
        chap_opt = struct.pack("!BBHB", self.CI_AUTHTYPE, 5, self.PPP_CHAP, 5)
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x96, chap_opt
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x96)

        target_totals = [55, 56, 63, 64, 65, 128, 129]
        for idx, total_len in enumerate(target_totals):
            chap_id = 0x10 + idx
            chal_len = total_len - 1 - secret_len
            challenge = bytes((i * 37 + idx) & 0xFF for i in range(chal_len))
            self.assertEqual(1 + len(secret) + len(challenge), total_len)

            chal_pkt = (
                struct.pack("!BBH", 1, chap_id, 4 + 1 + chal_len + 4)
                + bytes([chal_len])
                + challenge
                + b"bras"
            )
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_ppp_session_packet(ac_mac, sid, self.PPP_CHAP, chal_pkt)]
            )
            self.pg_start()
            _, rid, body = self.wait_for_ppp_control(self.PPP_CHAP, 2, ident=chap_id)
            self.assertEqual(rid, chap_id)
            self.assertEqual(body[0], 16)
            expected = hashlib.md5(
                bytes([chap_id]) + secret.encode("ascii") + challenge
            ).digest()
            self.assertEqual(
                body[1:17],
                expected,
                f"CHAP-MD5 mismatch at total MD5 input length {total_len}",
            )
            self.send_ppp_control(ac_mac, sid, self.PPP_CHAP, 3, chap_id, b"ok")
            if idx == 0:
                self.negotiate_ipcp(
                    ac_mac, sid, client_ip="10.96.0.2", peer_ip="10.96.0.1"
                )

    def test_pppoe_hostuniqless_256_candidate_saturation(self):
        """256+ Host-Uniq-less candidates must stay ambiguous without u8 wraparound and saturate API u8 to 255."""

        n_clients = 257
        base_hu = 0x91000
        for i in range(n_clients):
            r = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=base_hu + i,
            )
            self.assertEqual(r.retval, 0)

        self.vapi.cli("clear pppoe client history orphan")
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:91:01", b"bras-257", host_uniq=None)]
        )
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=0.3, filter_out_fn=self.is_not_padr)

        def _orphan_recorded():
            ev = self.dump_control_history(orphan=True)
            return len(ev) >= 1, ev

        events = self.wait_for_condition(
            _orphan_recorded, "257-candidate Host-Uniq-less PADO recorded as orphan"
        )
        last = events[-1]
        self.assertEqual(last.candidate_count, 255)
        self.assertEqual(last.top_match_count, 255)
        # Ensure zero clients mistakenly transitioned out of DISCOVERY.
        self.assertTrue(
            all(
                c.client_state == 1
                for c in self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
            )
        )

    def test_pppoe_pads_error_without_service_name_and_admin_stopped_exclusion(self):
        """Error PADS without Service-Name must be processed as error; multi-Service-Name PADS rejected; admin_stopped excluded."""

        ac_mac = "02:00:00:00:92:01"
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            service_name="fiber-vip",
        )
        self.assertEqual(resp.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado(ac_mac, self.AC_NAME, service_name=b"fiber-vip")]
        )
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        # A1: Non-error PADS carrying two Service-Name tags violates RFC 2516 and must be ignored.
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_pads(
                    ac_mac,
                    0x9201,
                    self.AC_NAME,
                    service_name=b"fiber-vip",
                    extra_tags=[self.pppoe_tag(0x0101, b"extra-svc")],
                )
            ]
        )
        self.pg_start()
        self.sleep(0.1)
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            2,
            "multi-Service-Name non-error PADS must be ignored",
        )

        # A2: Error PADS carrying Service-Name-Error (0x0201) WITHOUT a Service-Name tag
        # must be recognized as DISPOSITION_ERROR and return client to DISCOVERY.
        err_tags = b"".join(
            [
                self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big")),
                self.pppoe_tag(0x0201, b"service unavailable"),
            ]
        )
        err_pads = (
            Ether(dst=self.pg0.local_mac, src=ac_mac)
            / PPPoED(code=0x65, sessionid=0)
            / Raw(err_tags)
        )
        self.pg0.add_stream([err_pads])
        self.pg_start()
        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)
        hist = self.dump_control_history(pppoeclient_index=0)
        self.assertEqual(hist[-1].disposition, 3)  # DISPOSITION_ERROR
        self.assertEqual(hist[-1].error_tag_type, 0x0201)
        self.delete_all_clients()

        # Part B: admin_stopped client must NOT compete in Host-Uniq-less fallback selection.
        hu_active = 0x92101
        hu_stopped = 0x92102
        self.pg0.enable_capture()
        r1 = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=hu_active,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        r2 = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=hu_stopped,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(r1.retval, 0)
        self.assertEqual(r2.retval, 0)

        # Stop the second client administratively; it remains in DISCOVERY state but parked.
        d_stopped = [
            c
            for c in self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
            if c.host_uniq == hu_stopped
        ][0]
        self.vapi.cli(f"pppoe client stop {d_stopped.pppoeclient_index}")

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado("02:00:00:00:92:02", self.AC_NAME, host_uniq=None)]
        )
        self.pg_start()
        padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        hu_vals = [
            int.from_bytes(t.tag_value, "big")
            for t in padr.getlayer(PPPoED_Tags).tag_list
            if t.tag_type == 0x0103 and len(t.tag_value) == 4
        ]
        self.assertEqual(hu_vals, [hu_active])

    def test_pppoe_padr_oversize_and_p2_edge_guards(self):
        """Oversize PADO cookie rejection, tiny access MTU rejection, configured_mru cap, magic=0, and malformed TLVs."""

        # A. Tiny access interface MTU (< PPP_MIN_MRU + 8 = 136) must be rejected on create.
        orig_pg0_mtu = list(
            self.vapi.sw_interface_dump(sw_if_index=self.pg0.sw_if_index)[0].mtu
        )
        try:
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            with self.assertRaises(UnexpectedApiReturnValueError) as ctx:
                self.vapi.pppoeclient_add_del(
                    is_add=True,
                    sw_if_index=self.pg0.sw_if_index,
                    host_uniq=self.HOST_UNIQ,
                )
            self.assertEqual(ctx.exception.retval, self.INVALID_VALUE_RETVAL)
        finally:
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)

        # B. Oversize PADO cookie (> single buffer PADR) must be rejected cleanly in DISCOVERY
        # and malformed trailing bytes / non-zero End-Of-List must be dropped.
        ac_mac = "02:00:00:00:93:01"
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            mru=1400,
        )
        self.assertEqual(resp.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        # B1: PADO with 2 trailing truncated TLV bytes must be dropped with MALFORMED_TAGS.
        trunc_tags = (
            self.pppoe_tag(0x0101, b"")
            + self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big"))
            + self.pppoe_tag(0x0102, self.AC_NAME)
            + b"\x01\x02"
        )
        trunc_pado = (
            Ether(dst=self.pg0.local_mac, src=ac_mac)
            / PPPoED(code=0x07, sessionid=0)
            / Raw(trunc_tags)
        )
        malformed_before = self.get_node_error_count(
            "pppoe-discovery-input", "malformed PPPoE discovery tags"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([trunc_pado])
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=0.2, filter_out_fn=self.is_not_padr)
        self.assertEqual(
            self.get_node_error_count(
                "pppoe-discovery-input", "malformed PPPoE discovery tags"
            ),
            malformed_before + 1,
            "truncated TLV PADO must increment MALFORMED_TAGS counter",
        )
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            1,
        )

        # B2: PADO with non-zero End-Of-List length (type=0, len=2) must be dropped with MALFORMED_TAGS.
        bad_eol_tags = (
            self.pppoe_tag(0x0101, b"")
            + self.pppoe_tag(0x0103, self.HOST_UNIQ.to_bytes(4, "big"))
            + self.pppoe_tag(0x0102, self.AC_NAME)
            + struct.pack("!HH", 0x0000, 2)
            + b"\x00\x00"
        )
        bad_eol_pado = (
            Ether(dst=self.pg0.local_mac, src=ac_mac)
            / PPPoED(code=0x07, sessionid=0)
            / Raw(bad_eol_tags)
        )
        malformed_before = self.get_node_error_count(
            "pppoe-discovery-input", "malformed PPPoE discovery tags"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([bad_eol_pado])
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=0.2, filter_out_fn=self.is_not_padr)
        self.assertEqual(
            self.get_node_error_count(
                "pppoe-discovery-input", "malformed PPPoE discovery tags"
            ),
            malformed_before + 1,
            "non-zero EOL length PADO must increment MALFORMED_TAGS counter",
        )
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            1,
        )

        # B3: PADO with 2060B AC-Cookie that cannot fit into a single 2048B PADR buffer
        # must be rejected with BAD_LENGTH.
        oversize_pado = self.make_pado(ac_mac, self.AC_NAME, cookie=b"\xcd" * 2060)
        bad_len_before = self.get_node_error_count(
            "pppoe-discovery-input", "bad length in pppoe session pkt"
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([oversize_pado])
        self.pg_start()
        self.pg0.assert_nothing_captured(timeout=0.2, filter_out_fn=self.is_not_padr)
        self.assertEqual(
            self.get_node_error_count(
                "pppoe-discovery-input", "bad length in pppoe session pkt"
            ),
            bad_len_before + 1,
            "oversize AC-Cookie PADO must increment BAD_LENGTH counter",
        )
        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            1,
            "client must stay in DISCOVERY after malformed/oversize PADOs",
        )

        # C. Normal PADO/PADS proceeds; test configured_mru=1400 cap under Conf-Nak and magic==0.
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, 0x9301, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(0x9301)

        _, lcp_id, lcp_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(lcp_opts, self.CI_MRU)
        self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1400)

        # Peer suggests 1450 (> configured_mru=1400) -> clamps to 1400 (no progress, ignored).
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac,
            0x9301,
            self.PPP_LCP,
            self.PPP_CONFNAK,
            lcp_id,
            struct.pack("!BBH", self.CI_MRU, 4, 1450),
        )
        self.pg0.assert_nothing_captured(
            timeout=0.25,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None
            or self.parse_ppp_control(p, self.PPP_LCP)[0] != self.PPP_CONFREQ,
        )

        # Peer lowers to 1350 -> accepted; then peer suggests 1450 -> capped at 1400 (not 1450).
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac,
            0x9301,
            self.PPP_LCP,
            self.PPP_CONFNAK,
            lcp_id,
            struct.pack("!BBH", self.CI_MRU, 4, 1350),
        )
        _, lcp_id, lcp_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(lcp_opts, self.CI_MRU)
        self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1350)

        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac,
            0x9301,
            self.PPP_LCP,
            self.PPP_CONFNAK,
            lcp_id,
            struct.pack("!BBH", self.CI_MRU, 4, 1450),
        )
        _, lcp_id, lcp_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        mru_opt, _ = self.split_ppp_option(lcp_opts, self.CI_MRU)
        self.assertEqual(struct.unpack("!H", mru_opt[2:4])[0], 1400)

        # Peer sends 12 Conf-Reqs with Magic=0 -> must NOT trip 10-count loopback close.
        zero_magic = struct.pack("!BBI", 5, 6, 0)
        for step in range(12):
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac, 0x9301, self.PPP_LCP, self.PPP_CONFREQ, 0xA0 + step, zero_magic
            )
            expected = self.PPP_CONFNAK if step < 5 else self.PPP_CONFREJ
            self.wait_for_ppp_control(self.PPP_LCP, expected, ident=0xA0 + step)

        self.assertEqual(
            self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0].client_state,
            3,
            "magic == 0 must not close LCP as loopback",
        )

    def test_pppoe_zero_service_name_pads_rejected(self):
        """A non-error PADS without a Service-Name tag must be rejected even when service_name is unset."""

        ac_mac = "02:00:00:00:94:01"
        for svc_cfg in ("", "isp-gold"):
            self.delete_all_clients()
            self.pg0.enable_capture()
            r = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=self.HOST_UNIQ,
                username=self.AUTH_USERNAME,
                password=self.AUTH_PASSWORD,
                service_name=svc_cfg,
            )
            self.assertEqual(r.retval, 0)
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

            offer_svc = svc_cfg.encode("ascii") if svc_cfg else b""
            self.pg0.enable_capture()
            self.pg0.add_stream(
                [self.make_pado(ac_mac, self.AC_NAME, service_name=offer_svc)]
            )
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            # Non-error PADS with ZERO Service-Name tags MUST be rejected (RFC 2516 s5.4).
            zero_svc_tags = self.pppoe_tag(
                0x0103, self.HOST_UNIQ.to_bytes(4, "big")
            ) + self.pppoe_tag(0x0102, self.AC_NAME)
            zero_svc_pads = (
                Ether(dst=self.pg0.local_mac, src=ac_mac)
                / PPPoED(code=0x65, sessionid=0x9401)
                / Raw(zero_svc_tags)
            )
            self.pg0.add_stream([zero_svc_pads])
            self.pg_start()
            self.sleep(0.15)
            self.assertEqual(
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].client_state,
                2,
                f"0-Service-Name non-error PADS must be rejected (service_name={svc_cfg!r})",
            )

            # A valid PADS with exactly 1 Service-Name tag establishes the session.
            self.pg0.add_stream(
                [self.make_pads(ac_mac, 0x9401, self.AC_NAME, service_name=offer_svc)]
            )
            self.pg_start()
            self.wait_for_client_session(0x9401)

    def test_pppoe_effective_tx_mtu_enforced_despite_raised_pppox_mtu(self):
        """Raising pppox L3 MTU manually must NOT bypass the peer-negotiated LCP MRU."""

        ac_mac = "02:00:00:00:95:01"
        sid = 0x9501
        self.pg0.enable_capture()
        r = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            add_default_route4=True,
        )
        self.assertEqual(r.retval, 0)
        pppox_sw_if = r.pppox_sw_if_index
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid)

        # Peer advertises LCP MRU = 1400 on a default 1492 PPPoE session.
        self.negotiate_lcp_and_chap_md5(
            ac_mac, sid, self.AUTH_USERNAME, self.AUTH_PASSWORD, our_mru=1400
        )
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.95.0.2", peer_ip="10.95.0.1")

        # Operator manually raises pppox L3 MTU to 1500; effective TX cap must remain 1400.
        self.vapi.sw_interface_set_mtu(pppox_sw_if, [1500, 0, 0, 0])

        # 1400B IPv4 packet (20B IP + 1380B payload) must pass.
        ok_pkt = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst="198.51.100.95")
            / Raw(b"\x5a" * (1400 - 20))
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([ok_pkt])
        self.pg_start()
        rx_ok = self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE)
                and p[PPPoE].sessionid == sid
                and p.haslayer(PPP)
                and p[PPP].proto == self.PPP_IP
            ),
        )
        self.assertEqual(rx_ok[PPPoE].len, 1400 + 2)

        # 1401B and 1492B IPv4 packets exceed peer MRU 1400 and must be dropped.
        bad_len_before = self.get_node_error_count(
            "pppoeclient-session-output", "bad length in pppoe session pkt"
        )
        over_1401 = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst="198.51.100.95")
            / Raw(b"\x6b" * (1401 - 20))
        )
        over_1492 = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst="198.51.100.95")
            / Raw(b"\x7c" * (1492 - 20))
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([over_1401, over_1492])
        self.pg_start()
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE)
                and p[PPPoE].sessionid == sid
                and p.haslayer(PPP)
                and p[PPP].proto == self.PPP_IP
            ),
        )
        self.assertEqual(
            self.get_node_error_count(
                "pppoeclient-session-output", "bad length in pppoe session pkt"
            ),
            bad_len_before + 2,
            "both 1401B and 1492B packets must be dropped at session-output",
        )

    def test_pppoe_ipv6cp_iid_rejection_and_collision_guard(self):
        """IPv6CP must close when local IID is rejected and never adopt peer's IID as its own."""

        # Part A: Peer rejects our IPv6CP Interface-Identifier option; even if peer
        # later ACKs our empty Conf-Req and supplies its own IID, IPv6CP must close.
        _, sid, ac_mac = self.establish_session(session_id=0x9601)
        self.negotiate_lcp(ac_mac, sid)
        _, v6_id, v6_opts = self.wait_for_ppp_control(self.PPP_IPV6CP, self.PPP_CONFREQ)
        iid_opt, _ = self.split_ppp_option(v6_opts, self.CI_IFACEID)
        self.assertEqual(len(iid_opt), 10)

        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_IPV6CP, self.PPP_CONFREJ, v6_id, iid_opt
        )
        _, v6_id2, v6_opts2 = self.wait_for_ppp_control(
            self.PPP_IPV6CP, self.PPP_CONFREQ
        )
        self.assertEqual(
            v6_opts2, b"", "rejected IID must be omitted from next Conf-Req"
        )

        # ACK the empty Conf-Req and offer peer IID; ipv6cp_up must refuse and send Term-Req.
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_IPV6CP, self.PPP_CONFACK, v6_id2, b""
        )
        peer_iid = bytes.fromhex("0200000000000099")
        self.send_ppp_control(
            ac_mac,
            sid,
            self.PPP_IPV6CP,
            self.PPP_CONFREQ,
            0x61,
            struct.pack("!BB", self.CI_IFACEID, 10) + peer_iid,
        )
        self.wait_for_ppp_control(self.PPP_IPV6CP, self.PPP_TERMREQ)
        dbg = self.vapi.cli("show pppoe client debug")
        self.assertNotIn("ipv6cp OPENED", dbg)
        self.delete_all_clients()

        # Part B: Peer sends Conf-Req with peer_iid, then Conf-Naks our local IID
        # with the EXACT same peer_iid. Client must refuse the collision, regenerate
        # a distinct non-zero IID, and open with our_ipv6 != his_ipv6.
        _, sid2, ac_mac2 = self.establish_session(session_id=0x9602)
        self.negotiate_lcp(ac_mac2, sid2)
        _, v6_id, v6_opts = self.wait_for_ppp_control(self.PPP_IPV6CP, self.PPP_CONFREQ)
        orig_iid_opt, _ = self.split_ppp_option(v6_opts, self.CI_IFACEID)
        orig_iid = orig_iid_opt[2:10]
        peer_iid = bytes.fromhex("0200000000000099")
        if orig_iid == peer_iid:
            peer_iid = bytes.fromhex("0200000000000098")

        # Establish peer_iid first via peer's Conf-Req.
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac2,
            sid2,
            self.PPP_IPV6CP,
            self.PPP_CONFREQ,
            0x62,
            struct.pack("!BB", self.CI_IFACEID, 10) + peer_iid,
        )
        self.wait_for_ppp_control(self.PPP_IPV6CP, self.PPP_CONFACK, ident=0x62)

        # Now Conf-Nak client's IID with peer_iid itself (collision!).
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac2,
            sid2,
            self.PPP_IPV6CP,
            self.PPP_CONFNAK,
            v6_id,
            struct.pack("!BB", self.CI_IFACEID, 10) + peer_iid,
        )
        _, v6_id_new, v6_opts_new = self.wait_for_ppp_control(
            self.PPP_IPV6CP, self.PPP_CONFREQ
        )
        new_iid_opt, _ = self.split_ppp_option(v6_opts_new, self.CI_IFACEID)
        self.assertEqual(len(new_iid_opt), 10)
        new_iid = new_iid_opt[2:10]
        self.assertNotEqual(new_iid, b"\x00" * 8)
        self.assertNotEqual(new_iid, orig_iid)
        self.assertNotEqual(
            new_iid, peer_iid, "client must never adopt peer_iid as its local IID"
        )

        # ACK the regenerated distinct IID and verify IPv6CP opens cleanly.
        self.send_ppp_control(
            ac_mac2, sid2, self.PPP_IPV6CP, self.PPP_CONFACK, v6_id_new, v6_opts_new
        )
        self.wait_for_condition(
            lambda: (
                "ipv6cp OPENED" in self.vapi.cli("show pppoe client debug"),
                self.vapi.cli("show pppoe client debug"),
            ),
            "IPv6CP opened with distinct local and peer IIDs",
        )
        d = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
        self.assertNotEqual(str(d.ipv6cp_local), str(d.ipv6cp_peer))

    def test_pppoe_external_ipv6_ll_changed_mid_session_preserved(self):
        """If an external operator changes pppox link-local to C mid-session, teardown must NOT overwrite C with pre-session A."""

        ac_mac = "02:00:00:00:97:01"
        sid = 0x9701
        pppox_sw_if = self.add_client()
        if_name = self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].interface_name

        # External operator pre-enables IPv6 with link-local address A.
        self.vapi.sw_interface_ip6_enable_disable(sw_if_index=pppox_sw_if, enable=True)
        try:
            self.vapi.sw_interface_ip6_set_link_local_address(
                sw_if_index=pppox_sw_if, ip="fe80::aaaa:1"
            )
            self.assertIn("fe80::aaaa:1", self.get_ip6_ll_section(if_name))

            # Establish session and bring IPv6CP up (installs negotiated B).
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
            self.pg_start()
            self.wait_for_client_session(sid)
            self.negotiate_lcp(ac_mac, sid)
            self.negotiate_ipv6cp(ac_mac, sid)
            self.assert_ipv6cp_opened()

            # Mid-session, external operator explicitly changes link-local to C.
            self.vapi.sw_interface_ip6_set_link_local_address(
                sw_if_index=pppox_sw_if, ip="fe80::cccc:3"
            )
            self.assertIn("fe80::cccc:3", self.get_ip6_ll_section(if_name))

            # PADT teardown must preserve C (never clobber C with pre-session snapshot A).
            self.pg0.add_stream([self.make_padt(ac_mac, sid)])
            self.pg_start()
            self.wait_for_client_state(self.HOST_UNIQ, 1, 0)
            ll_after_padt = self.get_ip6_ll_section(if_name)
            self.assertIn(
                "fe80::cccc:3",
                ll_after_padt,
                f"PADT must preserve externally modified link-local C: {ll_after_padt}",
            )
            self.assertNotIn("fe80::aaaa:1", ll_after_padt)

            # Deleting client and reusing the interface must still keep C intact.
            self.delete_all_clients()
            pppox_sw_if2 = self.add_client()
            self.assertEqual(pppox_sw_if2, pppox_sw_if)
            ll_after_reuse = self.get_ip6_ll_section(if_name)
            self.assertIn(
                "fe80::cccc:3",
                ll_after_reuse,
                f"client deletion/reuse must preserve externally modified link-local C: {ll_after_reuse}",
            )
            self.assertNotIn("fe80::aaaa:1", ll_after_reuse)
        finally:
            if not self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES):
                self.add_client()
            self.vapi.sw_interface_ip6_enable_disable(
                sw_if_index=pppox_sw_if, enable=False
            )

    def test_pppoe_stopped_state_first_confreq_preserves_peer_options(self):
        """A peer Conf-Req waking an NCP from STOPPED must preserve peer options and rnak_loops."""

        _, sid, ac_mac = self.establish_session(session_id=0x9801)
        self.negotiate_lcp(ac_mac, sid)
        self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)

        # Expire all 10 IPCP + IPv6CP Configure-Request retransmissions (3s each)
        # so both NCPs enter STOPPED while LCP remains OPENED.
        for _ in range(14):
            self.vapi.cli("set clock adjust 3.5")
            self.sleep(0.05)
            dbg = self.vapi.cli("show pppoe client debug")
            if "ipcp STOPPED" in dbg and "ipv6cp STOPPED" in dbg:
                break
        dbg = self.vapi.cli("show pppoe client debug")
        self.assertIn("lcp OPENED", dbg)
        self.assertIn("ipcp STOPPED", dbg)
        self.assertIn("ipv6cp STOPPED", dbg)

        # Part A: Wake IPCP from STOPPED with peer's first Conf-Req carrying peer IP 10.98.0.1.
        peer_ip_opt = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(
            "10.98.0.1"
        )
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_IPCP, self.PPP_CONFREQ, 0x81, peer_ip_opt
        )

        got_peer_ack = False
        client_req = None
        deadline = time.time() + 10
        while not (got_peer_ack and client_req is not None):
            rem = deadline - time.time()
            self.assertGreater(rem, 0, "timed out waiting for IPCP STOPPED wake-up")
            pkt = self.pg0.wait_for_packet(
                timeout=min(rem, 2.0),
                filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_IPCP)
                is None,
            )
            code, ident, opts = self.parse_ppp_control(pkt, self.PPP_IPCP)
            if code == self.PPP_CONFACK and ident == 0x81:
                self.assertEqual(opts, peer_ip_opt)
                got_peer_ack = True
            elif code == self.PPP_CONFREQ:
                client_req = (ident, opts)

        # Assign 10.98.0.2 to client and ACK; verify peer IP 10.98.0.1 from the
        # STOPPED wake-up Conf-Req was preserved rather than clobbered by reset_ci.
        client_ip_opt = struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton(
            "10.98.0.2"
        )
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_IPCP, self.PPP_CONFNAK, client_req[0], client_ip_opt
        )
        _, cid2, copts2 = self.wait_for_ppp_control(self.PPP_IPCP, self.PPP_CONFREQ)
        self.send_ppp_control(
            ac_mac, sid, self.PPP_IPCP, self.PPP_CONFACK, cid2, copts2
        )
        self.wait_for_condition(
            lambda: (
                str(
                    self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                        0
                    ].ipv4_peer
                )
                == "10.98.0.1",
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0],
            ),
            "IPCP woken from STOPPED preserved first Conf-Req peer_addr 10.98.0.1",
        )
        d = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
        self.assertEqual(str(d.ipv4_local), "10.98.0.2")
        self.assertEqual(str(d.ipv4_peer), "10.98.0.1")

        # Part B: Wake IPv6CP from STOPPED with an invalid zero peer IID; verify the
        # first Conf-Nak increments rnak_loops (max_nak_loops=5) instead of being wiped
        # by reset_ci, so the 6th invalid Conf-Req escalates to Conf-Rej.
        zero_iid_opt = struct.pack("!BB", self.CI_IFACEID, 10) + (b"\x00" * 8)
        for step in range(6):
            self.pg0.enable_capture()
            self.send_ppp_control(
                ac_mac,
                sid,
                self.PPP_IPV6CP,
                self.PPP_CONFREQ,
                0x82 + step,
                zero_iid_opt,
            )
            expected = self.PPP_CONFNAK if step < 5 else self.PPP_CONFREJ
            self.wait_for_ppp_control(self.PPP_IPV6CP, expected, ident=0x82 + step)

    def test_pppoe_effective_tx_mtu_survives_temporary_tiny_carrier_and_config_update(
        self,
    ):
        """Temporary carrier MTU drop to 68 during a client MTU update must NOT zero effective_tx_mtu or erase peer LCP MRU."""

        ac_mac = "02:00:00:00:9A:01"
        sid = 0x9A01
        orig_pg0_mtu = list(
            self.vapi.sw_interface_dump(sw_if_index=self.pg0.sw_if_index)[0].mtu
        )
        self.pg0.enable_capture()
        r = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            add_default_route4=True,
        )
        self.assertEqual(r.retval, 0)
        pppox_sw_if = r.pppox_sw_if_index
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        try:
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
            self.pg_start()
            self.wait_for_client_session(sid)

            # Peer negotiates LCP MRU = 1400 on a default 1492 PPPoE session.
            self.negotiate_lcp_and_chap_md5(
                ac_mac, sid, self.AUTH_USERNAME, self.AUTH_PASSWORD, our_mru=1400
            )
            self.negotiate_ipcp(ac_mac, sid, client_ip="10.96.0.2", peer_ip="10.96.0.1")

            # Drop access carrier MTU to 68 (carrier_max == 0), update configured MTU to 1450,
            # then restore access carrier MTU and raise pppox L3 MTU to 1500.
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            opt_r = self.vapi.pppoeclient_set_options(pppoeclient_index=0, mtu=1450)
            self.assertEqual(opt_r.retval, 0)
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)
            self.vapi.sw_interface_set_mtu(pppox_sw_if, [1500, 0, 0, 0])

            # 1400B packet must pass; 1401B packet must still be blocked by cached peer MRU 1400.
            ok_1400 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="198.51.100.96")
                / Raw(b"\x4a" * (1400 - 20))
            )
            self.pg0.enable_capture()
            self.pg0.add_stream([ok_1400])
            self.pg_start()
            rx_ok = self.pg0.wait_for_packet(
                timeout=10,
                filter_out_fn=lambda p: not (
                    p.haslayer(PPPoE)
                    and p[PPPoE].sessionid == sid
                    and p.haslayer(PPP)
                    and p[PPP].proto == self.PPP_IP
                ),
            )
            self.assertEqual(rx_ok[PPPoE].len, 1400 + 2)

            bad_before = self.get_node_error_count(
                "pppoeclient-session-output", "bad length in pppoe session pkt"
            )
            over_1401 = (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="198.51.100.96")
                / Raw(b"\x4b" * (1401 - 20))
            )
            self.pg0.enable_capture()
            self.pg0.add_stream([over_1401])
            self.pg_start()
            self.pg0.assert_nothing_captured(
                timeout=0.3,
                filter_out_fn=lambda p: not (
                    p.haslayer(PPPoE)
                    and p[PPPoE].sessionid == sid
                    and p.haslayer(PPP)
                    and p[PPP].proto == self.PPP_IP
                ),
            )
            self.assertEqual(
                self.get_node_error_count(
                    "pppoeclient-session-output", "bad length in pppoe session pkt"
                ),
                bad_before + 1,
                "1401B packet must still be blocked by LCP peer MRU 1400 after carrier recovery",
            )
        finally:
            self.delete_all_clients()
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)

    def test_pppoe_ctrl_tx_failure_preserves_fsm_snapshot_and_blocks_opened(self):
        """Local control TX failure preserves snapshot, blocks ACKSENT/OPENED, and terminates cleanly on persistent drop."""

        orig_pg0_mtu = list(
            self.vapi.sw_interface_dump(sw_if_index=self.pg0.sw_if_index)[0].mtu
        )
        try:
            # Part A: REQSENT retransmit fails locally (access MTU=68); original snapshot,
            # reqid, and pending state remain intact so ACK for original reqid succeeds after recovery.
            _, sid1, ac_mac1 = self.establish_session(session_id=0x9B01)
            _, orig_id, orig_opts = self.wait_for_ppp_control(
                self.PPP_LCP, self.PPP_CONFREQ
            )

            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            self.pg0.enable_capture()
            self.vapi.cli("set clock adjust 3.5")
            self.sleep(0.1)
            self.pg0.assert_nothing_captured(
                timeout=0.25,
                filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None,
            )

            # Restore carrier MTU and ACK the original Conf-Req snapshot -> must enter ACKRCVD.
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)
            self.send_ppp_control(
                ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFACK, orig_id, orig_opts
            )
            self.assertIn("lcp ACKRCVD", self.vapi.cli("show pppoe client debug"))

            # Part B: In ACKRCVD, drop access MTU to 68 and send peer's Conf-Req.
            # Sending Conf-Ack fails locally -> FSM must stay in ACKRCVD and NOT enter OPENED.
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            self.pg0.enable_capture()
            self.send_ppp_control(ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x55)
            self.pg0.assert_nothing_captured(
                timeout=0.25,
                filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None,
            )
            dbg = self.vapi.cli("show pppoe client debug")
            self.assertIn("lcp ACKRCVD", dbg)
            self.assertNotIn("lcp OPENED", dbg)

            # Restore carrier MTU and resend peer's Conf-Req -> Conf-Ack succeeds and LCP opens.
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)
            self.pg0.enable_capture()
            self.send_ppp_control(ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x55)
            self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x55)
            self.assertIn("lcp OPENED", self.vapi.cli("show pppoe client debug"))

            # Part C1: Combined OPENED + RCR+ (ACT_TLD | ACT_IRC | ACT_SCR | ACT_SCA)
            # under access MTU=68 must downgrade ACKSENT -> REQSENT when Conf-Ack fails
            # locally, so a subsequent peer Conf-Ack enters ACKRCVD rather than OPENED.
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            self.pg0.enable_capture()
            self.send_ppp_control(ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x56)
            self.pg0.assert_nothing_captured(
                timeout=0.25,
                filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None,
            )
            dbg = self.vapi.cli("show pppoe client debug")
            self.assertIn("lcp REQSENT", dbg)
            self.assertNotIn("lcp ACKSENT", dbg)
            self.assertNotIn("lcp OPENED", dbg)

            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)
            self.pg0.enable_capture()
            self.vapi.cli("set clock adjust 3.5")
            self.sleep(0.05)
            _, c1_id, c1_opts = self.wait_for_ppp_control(
                self.PPP_LCP, self.PPP_CONFREQ
            )
            self.send_ppp_control(
                ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFACK, c1_id, c1_opts
            )
            dbg = self.vapi.cli("show pppoe client debug")
            self.assertIn("lcp ACKRCVD", dbg)
            self.assertNotIn("lcp OPENED", dbg)

            # Part C2: Re-open LCP, enter ACKSENT via normal renegotiation, then fail
            # pure ACT_SCA in ACKSENT -> must downgrade ACKSENT -> REQSENT so ACKing our
            # pending Conf-Req enters ACKRCVD instead of OPENED.
            self.pg0.enable_capture()
            self.send_ppp_control(ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x56)
            self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x56)
            self.assertIn("lcp OPENED", self.vapi.cli("show pppoe client debug"))

            self.pg0.enable_capture()
            self.send_ppp_control(ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x57)
            c2_req = None
            c2_ack_seen = False
            deadline = time.time() + 10.0
            while c2_req is None or not c2_ack_seen:
                rem = deadline - time.time()
                self.assertGreater(rem, 0, "timed out collecting OPENED->ACKSENT msgs")
                pkt = self.pg0.wait_for_packet(
                    timeout=min(rem, 2.0),
                    filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP)
                    is None,
                )
                code, ident, body = self.parse_ppp_control(pkt, self.PPP_LCP)
                if code == self.PPP_CONFREQ:
                    c2_req = (ident, body)
                elif code == self.PPP_CONFACK and ident == 0x57:
                    c2_ack_seen = True
            self.assertIn("lcp ACKSENT", self.vapi.cli("show pppoe client debug"))

            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            self.pg0.enable_capture()
            self.send_ppp_control(ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFREQ, 0x58)
            self.pg0.assert_nothing_captured(
                timeout=0.25,
                filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None,
            )
            dbg = self.vapi.cli("show pppoe client debug")
            self.assertIn("lcp REQSENT", dbg)
            self.assertNotIn("lcp ACKSENT", dbg)

            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)
            self.send_ppp_control(
                ac_mac1, sid1, self.PPP_LCP, self.PPP_CONFACK, c2_req[0], c2_req[1]
            )
            dbg = self.vapi.cli("show pppoe client debug")
            self.assertIn("lcp ACKRCVD", dbg)
            self.assertNotIn("lcp OPENED", dbg)

            # Part D: Persistent local TX failure (access MTU stays 68) must still
            # consume retransmits and deterministically leave SESSION via EV_TO_MINUS.
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, [68, 0, 0, 0])
            exited_session = False
            for _ in range(14):
                self.vapi.cli("set clock adjust 3.5")
                self.sleep(0.06)
                dump = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)
                if dump and dump[0].client_state == 1 and dump[0].session_id == 0:
                    exited_session = True
                    break
            self.assertTrue(
                exited_session,
                "persistent local control TX failure must exhaust retransmits and exit SESSION",
            )
        finally:
            self.delete_all_clients()
            self.vapi.sw_interface_set_mtu(self.pg0.sw_if_index, orig_pg0_mtu)

    def test_pppoe_req_pending_blocks_stale_confack_after_termack_and_in_opened(self):
        """Consumed req_pending must ignore replayed Conf-Ack after ACKRCVD->REQSENT Term-Ack and in OPENED."""

        _, sid, ac_mac = self.establish_session(session_id=0x9C01)
        _, id1, opts1 = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)

        # Consume req #1 -> ACKRCVD (req_pending = 0).
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, id1, opts1)
        self.assertIn("lcp ACKRCVD", self.vapi.cli("show pppoe client debug"))

        # Peer sends Term-Ack -> ACKRCVD falls back to REQSENT without issuing a new Conf-Req
        # (req_pending remains 0).
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_TERMACK, 0x11)
        self.assertIn("lcp REQSENT", self.vapi.cli("show pppoe client debug"))

        # Replaying old Conf-Ack(id1, opts1) must be ignored (stay in REQSENT, never re-enter ACKRCVD).
        self.pg0.enable_capture()
        for _ in range(3):
            self.send_ppp_control(
                ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, id1, opts1
            )
        self.pg0.assert_nothing_captured(
            timeout=0.25,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None,
        )
        self.assertIn("lcp REQSENT", self.vapi.cli("show pppoe client debug"))

        # Timer expiry allocates a fresh reqid (id2 != id1) and sets req_pending = 1.
        self.pg0.enable_capture()
        self.vapi.cli("set clock adjust 3.5")
        self.sleep(0.05)
        _, id2, opts2 = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.assertNotEqual(id2, id1)

        # Complete LCP + IPCP to OPENED.
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, id2, opts2)
        self.pg0.enable_capture()
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x71)
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x71)
        self.assertIn("lcp OPENED", self.vapi.cli("show pppoe client debug"))
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.94.0.2", peer_ip="10.94.0.1")

        # Part B: Replaying late Conf-Ack(id2, opts2) matching the last snapshot while OPENED
        # must be ignored instead of triggering down() and link renegotiation.
        self.pg0.enable_capture()
        self.send_ppp_control(ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, id2, opts2)
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_LCP) is None,
        )
        dbg = self.vapi.cli("show pppoe client debug")
        self.assertIn("lcp OPENED", dbg)
        self.assertIn("ipcp OPENED", dbg)
        d = self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[0]
        self.assertEqual(str(d.ipv4_local), "10.94.0.2")

    def test_pppoe_wildcard_vlan_request_timeout_resets_learned_vlan(self):
        """A wildcard VLAN client timing out in REQUEST must clear learned session_vlan before the next PADI."""

        vlan = 457
        subif = self.vapi.create_subif(
            sw_if_index=self.pg0.sw_if_index,
            sub_id=vlan,
            sub_if_flags=VppEnum.vl_api_sub_if_flags_t.SUB_IF_API_FLAG_DEFAULT,
        )
        sub_sw_if_index = subif.sw_if_index
        self.vapi.sw_interface_set_flags(sw_if_index=sub_sw_if_index, flags=1)

        try:
            self.pg0.enable_capture()
            r = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=sub_sw_if_index,
                host_uniq=self.HOST_UNIQ,
                timeout=2,
            )
            self.assertEqual(r.retval, 0)
            padi1 = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.assertFalse(padi1.haslayer(Dot1Q))

            # PADO on VLAN 457 moves client to REQUEST and teaches session_vlan = 457.
            ac_mac = "02:00:00:00:9D:01"
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, vlan=vlan)])
            self.pg_start()
            padr = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)
            self.assertTrue(padr.haslayer(Dot1Q))
            self.assertEqual(padr[Dot1Q].vlan, vlan)

            # No PADS arrives; advance clock past total discovery timeout (2s) so REQUEST
            # resets to DISCOVERY and emits a fresh PADI WITHOUT the stale learned VLAN 457.
            self.pg0.enable_capture()
            self.vapi.cli("set clock adjust 3.0")
            self.sleep(0.05)
            padi2 = self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
            self.assertFalse(
                padi2.haslayer(Dot1Q),
                f"PADI after REQUEST timeout leaked stale learned VLAN: {padi2.summary()}",
            )
            self.assertEqual(
                self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)[
                    0
                ].client_state,
                1,
            )
        finally:
            self.delete_all_clients()
            self.vapi.delete_subif(sub_sw_if_index)

    def test_pppoe_plugin_ip6_link_refcount_released_with_external_global_and_ll_change(
        self,
    ):
        """Plugin-enabled ip6_link must still release its 1 refcount when external global IPv6 + LL C exist."""

        ac_mac = "02:00:00:00:9E:01"
        sid = 0x9E01
        pppox_sw_if = self.add_client()
        if_name = self.vapi.sw_interface_dump(sw_if_index=pppox_sw_if)[0].interface_name
        self.assertIn("IP6 disabled", self.vapi.cli(f"show ip6 interface {if_name}"))

        global_added = False
        try:
            # Plugin brings IPv6CP up, acquiring 1 ip6_link reference (0 -> 1).
            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
            self.pg_start()
            self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

            self.pg0.enable_capture()
            self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
            self.pg_start()
            self.wait_for_client_session(sid)
            self.negotiate_lcp(ac_mac, sid)
            self.negotiate_ipv6cp(ac_mac, sid)
            self.assert_ipv6cp_opened()

            # Mid-session, external operator adds a global IPv6 address (refcount 1 -> 2)
            # AND changes link-local to C.
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pppox_sw_if, prefix="2001:db8:cafe::1/64", is_add=True
            )
            global_added = True
            self.vapi.sw_interface_ip6_set_link_local_address(
                sw_if_index=pppox_sw_if, ip="fe80::c0de:9"
            )
            self.assertIn("fe80::c0de:9", self.get_ip6_ll_section(if_name))

            # PADT teardown releases the plugin's 1 reference (2 -> 1); external global
            # address and modified link-local C MUST remain intact.
            self.pg0.add_stream([self.make_padt(ac_mac, sid)])
            self.pg_start()
            self.wait_for_client_state(self.HOST_UNIQ, 1, 0)
            ip6_out = self.vapi.cli(f"show ip6 interface {if_name}")
            self.assertIn("2001:db8:cafe::1", ip6_out)
            self.assertIn("fe80::c0de:9", ip6_out)

            # External operator removes the global IPv6 address (refcount 1 -> 0):
            # if the plugin leaked its reference, IPv6 would stay enabled here!
            self.vapi.sw_interface_add_del_address(
                sw_if_index=pppox_sw_if, prefix="2001:db8:cafe::1/64", is_add=False
            )
            global_added = False
            self.assertIn(
                "IP6 disabled",
                self.vapi.cli(f"show ip6 interface {if_name}"),
                "removing external global IPv6 must drop ip6_link refcount to 0",
            )

            # Deleting and reusing the pppox slot must remain cleanly IP6 disabled.
            self.delete_all_clients()
            pppox_sw_if2 = self.add_client()
            self.assertEqual(pppox_sw_if2, pppox_sw_if)
            self.assertIn(
                "IP6 disabled", self.vapi.cli(f"show ip6 interface {if_name}")
            )
        finally:
            if global_added:
                if not self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES):
                    self.add_client()
                self.vapi.sw_interface_add_del_address(
                    sw_if_index=pppox_sw_if, prefix="2001:db8:cafe::1/64", is_add=False
                )


@unittest.skipIf(
    "pppoeclient" in config.excluded_plugins, "Exclude pppoeclient plugin tests"
)
class TestPPPoEClientWorkers(VppTestCase):
    """PPPoE client multi-worker concurrency tests."""

    vpp_worker_count = 2

    @classmethod
    def setUpClass(cls):
        super(TestPPPoEClientWorkers, cls).setUpClass()
        try:
            cls.create_pg_interfaces(range(1))
            cls.pg0.admin_up()
            cls.pg0.config_ip4()
            cls.pg0.config_ip6()
            cls.pg0.resolve_arp()
            cls.pg0.resolve_ndp()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        super(TestPPPoEClientWorkers, cls).tearDownClass()

    def setUp(self):
        super(TestPPPoEClientWorkers, self).setUp()
        self.vapi.cli("clear pppoe client history orphan")

    def tearDown(self):
        try:
            self.delete_all_clients()
        finally:
            super(TestPPPoEClientWorkers, self).tearDown()

    def test_pppoe_workers_dual_stack_forwarding_barrier_routes_and_teardown(self):
        """Multi-worker session bring-up, dual-stack forwarding, barrier route install, and PADT/delete teardown."""

        max_payload_tag = self.pppoe_tag(0x0120, struct.pack("!H", 4000))
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            mtu=4000,
            mru=4000,
            add_default_route4=True,
            add_default_route6=True,
        )
        self.assertEqual(resp.retval, 0)
        pppox_sw_if = resp.pppox_sw_if_index

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        ac_mac = "02:00:00:00:00:88"
        sid = 0x6001

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pado(ac_mac, self.AC_NAME, extra_tags=[max_payload_tag])]
        )
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pads(ac_mac, sid, self.AC_NAME, extra_tags=[max_payload_tag])]
        )
        self.pg_start()
        self.wait_for_client_session(sid)

        self.negotiate_lcp_and_chap_md5(
            ac_mac, sid, self.AUTH_USERNAME, self.AUTH_PASSWORD, our_mru=4000
        )
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.88.0.2", peer_ip="10.88.0.1")
        self.negotiate_ipv6cp(ac_mac, sid)
        self.assert_ipv6cp_opened()

        def _dual_routes_installed():
            r4 = self.vapi.ip_route_dump(0, False)
            r6 = self.vapi.ip_route_dump(0, True)
            ok4 = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if for p in r.route.paths)
                for r in r4
            )
            ok6 = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if for p in r.route.paths)
                for r in r6
            )
            return ok4 and ok6, (ok4, ok6)

        self.wait_for_condition(
            _dual_routes_installed, "worker barrier-safe IPv4 + IPv6 default routes"
        )

        # Bidirectional IPv4 and IPv6 forwarding across worker threads.
        rx_v4 = [
            self.make_ppp_session_packet(
                ac_mac,
                sid,
                self.PPP_IP,
                bytes(IP(src="10.88.0.9", dst=self.pg0.remote_ip4) / Raw(b"w4-rx")),
            )
            for _ in range(4)
        ]
        self.pg0.enable_capture()
        self.pg0.add_stream(rx_v4)
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (p.haslayer(IP) and p[IP].src == "10.88.0.9"),
        )

        rx_v6 = [
            self.make_ppp_session_packet(
                ac_mac,
                sid,
                self.PPP_IPV6,
                bytes(
                    IPv6(src="2001:db8:88::9", dst=self.pg0.remote_ip6) / Raw(b"w6-rx")
                ),
            )
            for _ in range(4)
        ]
        self.pg0.enable_capture()
        self.pg0.add_stream(rx_v6)
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(IPv6) and p[IPv6].src == "2001:db8:88::9"
            ),
        )

        # TX IPv4 + IPv6 (including jumbo chained IPv4 within RFC 4638 4000B payload) via default routes.
        tx_v4 = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst="198.51.100.1")
            / Raw(b"\x5a" * 3500)
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([tx_v4])
        self.pg_start()
        ppp_v4 = self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE) and p.haslayer(PPP) and p[PPP].proto == self.PPP_IP
            ),
        )
        self.assertEqual(ppp_v4[PPPoE].len, 3500 + 20 + 2)

        tx_v6 = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IPv6(src=self.pg0.remote_ip6, dst="2001:db8:99::1")
            / Raw(b"w6-tx")
        )
        self.pg0.enable_capture()
        self.pg0.add_stream([tx_v6])
        self.pg_start()
        ppp_v6 = self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE) and p.haslayer(PPP) and p[PPP].proto == self.PPP_IPV6
            ),
        )
        self.assertEqual(ppp_v6[PPPoE].sessionid, sid)

        # Worker ingress PADT handoff teardown + explicit client deletion under barrier.
        self.pg0.add_stream([self.make_padt(ac_mac, sid)])
        self.pg_start()
        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

        def _dual_routes_withdrawn():
            r4 = self.vapi.ip_route_dump(0, False)
            r6 = self.vapi.ip_route_dump(0, True)
            has4 = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if for p in r.route.paths)
                for r in r4
            )
            has6 = any(
                r.route.prefix.prefixlen == 0
                and any(p.sw_if_index == pppox_sw_if for p in r.route.paths)
                for r in r6
            )
            return not has4 and not has6, (has4, has6)

        self.wait_for_condition(
            _dual_routes_withdrawn, "PADT withdraws IPv4 + IPv6 default routes"
        )
        self.remove_client()
        self.assertEqual(
            len(self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)), 0
        )

    def test_pppoe_workers_live_pool_growth_preserves_early_sessions(self):
        """Multi-worker online pool growth (>140 new clients) must keep active dual-stack sessions healthy."""

        early_hu = 0x71000
        ac_mac = "02:00:00:00:71:01"
        sid = 0x7101
        self.pg0.enable_capture()
        resp = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=early_hu,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            add_default_route4=True,
            add_default_route6=True,
        )
        self.assertEqual(resp.retval, 0)

        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)
        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME, host_uniq=early_hu)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [self.make_pads(ac_mac, sid, self.AC_NAME, host_uniq=early_hu)]
        )
        self.pg_start()
        self.wait_for_client_state(early_hu, 3, sid)

        self.negotiate_lcp_and_chap_md5(
            ac_mac, sid, self.AUTH_USERNAME, self.AUTH_PASSWORD
        )
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.71.0.2", peer_ip="10.71.0.1")
        self.negotiate_ipv6cp(ac_mac, sid)
        self.assert_ipv6cp_opened()

        # Dynamically allocate 145 new clients online while workers are active and session 0 is OPENED.
        extra_n = 145
        for i in range(extra_n):
            r = self.vapi.pppoeclient_add_del(
                is_add=True,
                sw_if_index=self.pg0.sw_if_index,
                host_uniq=0x71100 + i,
            )
            self.assertEqual(r.retval, 0)

        self.assertEqual(
            len(self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)),
            1 + extra_n,
        )

        # Verify early session still handles LCP Echo, dual-stack forwarding, and live IPCP renegotiation.
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, 9, 0x71, struct.pack("!I", 0xABCD0001)
        )
        _, rep_id, _ = self.wait_for_ppp_control_session(
            sid, self.PPP_LCP, 10, ident=0x71
        )
        self.assertEqual(rep_id, 0x71)

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac_mac,
                    sid,
                    self.PPP_IP,
                    bytes(
                        IP(src="10.71.0.9", dst=self.pg0.remote_ip4) / Raw(b"wgrow4")
                    ),
                )
            ]
        )
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (p.haslayer(IP) and p[IP].src == "10.71.0.9"),
        )

        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                self.make_ppp_session_packet(
                    ac_mac,
                    sid,
                    self.PPP_IPV6,
                    bytes(
                        IPv6(src="2001:db8:71::9", dst=self.pg0.remote_ip6)
                        / Raw(b"wgrow6")
                    ),
                )
            ]
        )
        self.pg_start()
        self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(IPv6) and p[IPv6].src == "2001:db8:71::9"
            ),
        )

        # Verify worker TX forwarding for BOTH IPv4 and IPv6 on early session after pool growth.
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="198.51.100.71")
                / Raw(b"wgrow-tx4"),
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IPv6(src=self.pg0.remote_ip6, dst="2001:db8:71:cafe::1")
                / Raw(b"wgrow-tx6"),
            ]
        )
        self.pg_start()
        seen_tx = set()
        tx_deadline = time.time() + 10
        while len(seen_tx) < 2:
            rem = tx_deadline - time.time()
            self.assertGreater(
                rem, 0, f"missing worker TX after pool growth: {seen_tx}"
            )
            pkt = self.pg0.wait_for_packet(
                timeout=min(rem, 2.0),
                filter_out_fn=lambda p: not (
                    p.haslayer(PPPoE)
                    and p[PPPoE].sessionid == sid
                    and p.haslayer(PPP)
                    and p[PPP].proto in (self.PPP_IP, self.PPP_IPV6)
                ),
            )
            seen_tx.add(pkt[PPP].proto)
            if pkt[PPP].proto == self.PPP_IP:
                self.assertTrue(pkt.haslayer(IP))
                self.assertEqual(pkt[IP].dst, "198.51.100.71")
                self.assertEqual(bytes(pkt[Raw].load), b"wgrow-tx4")
            elif pkt[PPP].proto == self.PPP_IPV6:
                self.assertTrue(pkt.haslayer(IPv6))
                self.assertEqual(pkt[IPv6].dst, "2001:db8:71:cafe::1")
                self.assertEqual(bytes(pkt[Raw].load), b"wgrow-tx6")
        self.assertEqual(seen_tx, {self.PPP_IP, self.PPP_IPV6})

        # Live IPCP renegotiation under workers after pool reallocation.
        self.renegotiate_ncp_from_opened(
            ac_mac,
            sid,
            self.PPP_IPCP,
            0x75,
            struct.pack("!BB", self.CI_IP_ADDR, 6) + socket.inet_aton("10.71.0.11"),
            expected_opt_type=self.CI_IP_ADDR,
            expected_opt_value=socket.inet_aton("10.71.0.12"),
            nak_opt=struct.pack("!BB", self.CI_IP_ADDR, 6)
            + socket.inet_aton("10.71.0.12"),
        )

        self.wait_for_condition(
            lambda: (
                str(self.wait_for_client_state(early_hu, 3, sid).ipv4_local)
                == "10.71.0.12",
                self.wait_for_client_state(early_hu, 3, sid),
            ),
            "multi-worker early session completed live IPCP renegotiation after pool growth",
        )

        self.delete_all_clients()
        self.assertEqual(
            len(self.vapi.pppoeclient_dump(sw_if_index=self.ALL_INTERFACES)), 0
        )

    def test_pppoe_workers_sync_effective_tx_mtu_before_first_pap(self):
        """Under multi-worker mode, LCP OPENED must publish effective_tx_mtu synchronously before first PAP."""

        ac_mac = "02:00:00:00:9F:01"
        sid = 0x9F01
        long_user = "u" * 64
        long_pass = "p" * 64
        self.pg0.enable_capture()
        r = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=long_user,
            password=long_pass,
        )
        self.assertEqual(r.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid)

        # Peer advertises MRU = 128 and requests PAP (0xc023).  The 64B+64B PAP-Auth-Req
        # is 134B (136B with PPP protocol header) > 128+2 and must be blocked on the very
        # first PAP send even before async main-thread mtu_callback RPC executes.
        _, lcp_id, lcp_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        peer_opts = struct.pack("!BBH", self.CI_MRU, 4, 128) + struct.pack(
            "!BBH", self.CI_AUTHTYPE, 4, self.PPP_PAP
        )
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x91, peer_opts
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x91)

        # Sending Conf-Ack transitions LCP -> OPENED -> ppp_lcp_up() -> on_mtu_change() -> on_auth_start().
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, lcp_id, lcp_opts
        )
        self.pg0.assert_nothing_captured(
            timeout=0.4,
            filter_out_fn=lambda p: self.parse_ppp_control(p, self.PPP_PAP) is None,
        )
        self.assertIn("lcp OPENED", self.vapi.cli("show pppoe client debug"))
        self.assertIn("phase AUTHENTICATE", self.vapi.cli("show pppoe client debug"))

    def test_pppoe_workers_padt_teardown_drains_inflight_tx_cleanly(self):
        """Under multi-worker TX forwarding, PADT teardown must drain in-flight workers before zeroing L2 encap fields."""

        ac_mac = "02:00:00:00:9E:01"
        sid = 0x9E01
        self.pg0.enable_capture()
        r = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
            add_default_route4=True,
        )
        self.assertEqual(r.retval, 0)
        pppox_sw_if = r.pppox_sw_if_index
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid)

        self.negotiate_lcp_and_chap_md5(
            ac_mac, sid, self.AUTH_USERNAME, self.AUTH_PASSWORD
        )
        self.negotiate_ipcp(ac_mac, sid, client_ip="10.98.0.2", peer_ip="10.98.0.1")

        self.wait_for_condition(
            lambda: (
                any(
                    rt.route.prefix.prefixlen == 0
                    and any(p.sw_if_index == pppox_sw_if for p in rt.route.paths)
                    for rt in self.vapi.ip_route_dump(0, False)
                ),
                "waiting for default v4 route",
            ),
            "worker default IPv4 route installed before PADT race test",
        )

        # Baseline TX packet confirms encap header before PADT arrives.
        def _make_tx_v4(tag):
            return (
                Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
                / IP(src=self.pg0.remote_ip4, dst="198.51.100.98")
                / Raw(tag)
            )

        self.pg0.enable_capture()
        self.pg0.add_stream([_make_tx_v4(b"padt-base")], worker=0)
        self.pg_start()
        base_rx = self.pg0.wait_for_packet(
            timeout=10,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE) and p.haslayer(PPP) and p[PPP].proto == self.PPP_IP
            ),
        )
        self.assertEqual(base_rx[Ether].dst.lower(), ac_mac.lower())
        self.assertEqual(base_rx[PPPoE].sessionid, sid)

        # Interleave active IPv4 TX bursts across BOTH workers with an ingress PADT
        # handed off to main thread so barrier drain protects L2 encap zeroing.
        # Bound pg0 maxframe so pre-PADT worker frames complete egress before
        # pg-input reads the PADT frame while w0/w1 remain active across teardown.
        stream_w0 = [_make_tx_v4(f"w0-{i:02d}".encode("ascii")) for i in range(128)]
        stream_w1 = (
            [_make_tx_v4(f"w1a-{i:02d}".encode("ascii")) for i in range(16)]
            + [self.make_padt(ac_mac, sid)]
            + [_make_tx_v4(f"w1b-{i:02d}".encode("ascii")) for i in range(32)]
        )
        self.pg0.enable_capture()
        self.pg0.maxframe = 8
        try:
            self.pg0.add_stream(stream_w0, worker=0)
            self.pg0.add_stream(stream_w1, worker=1)
            self.pg_start()
        finally:
            self.pg0.maxframe = None
        self.wait_for_client_state(self.HOST_UNIQ, 1, 0)

        emitted = []
        try:
            while True:
                pkt = self.pg0.wait_for_packet(
                    timeout=0.3,
                    filter_out_fn=lambda p: not (
                        p.haslayer(PPPoE)
                        and p.haslayer(PPP)
                        and p[PPP].proto == self.PPP_IP
                    ),
                )
                emitted.append(pkt)
        except CaptureTimeoutError:
            pass

        self.assertGreater(
            len(emitted),
            0,
            "expected in-flight worker TX packets alongside concurrent PADT teardown",
        )
        for pkt in emitted:
            self.assertEqual(
                pkt[Ether].dst.lower(),
                ac_mac.lower(),
                "worker TX emitted corrupted/zeroed AC MAC during PADT teardown",
            )
            self.assertEqual(
                pkt[Ether].src.lower(),
                self.pg0.local_mac.lower(),
                "worker TX emitted corrupted source MAC during PADT teardown",
            )
            self.assertEqual(
                pkt[PPPoE].sessionid,
                sid,
                "worker TX emitted corrupted/zeroed session_id during PADT teardown",
            )

        self.wait_for_condition(
            lambda: (
                not any(
                    rt.route.prefix.prefixlen == 0
                    and any(p.sw_if_index == pppox_sw_if for p in rt.route.paths)
                    for rt in self.vapi.ip_route_dump(0, False)
                ),
                "waiting for default v4 route withdrawal",
            ),
            "PADT teardown withdrew default IPv4 route cleanly",
        )

        # Post-teardown TX must emit zero PPPoE session frames and keep VPP healthy.
        self.pg0.enable_capture()
        self.pg0.add_stream(
            [_make_tx_v4(f"after-{i}".encode("ascii")) for i in range(4)], worker=0
        )
        self.pg_start()
        self.pg0.assert_nothing_captured(
            timeout=0.3,
            filter_out_fn=lambda p: not (
                p.haslayer(PPPoE) and p.haslayer(PPP) and p[PPP].proto == self.PPP_IP
            ),
        )


for _attr_name, _attr_val in TestPPPoEClient.__dict__.items():
    if not _attr_name.startswith(("test_", "__", "setUp", "tearDown")):
        setattr(TestPPPoEClientWorkers, _attr_name, _attr_val)


@unittest.skipIf(
    "pppoeclient" in config.excluded_plugins, "Exclude pppoeclient plugin tests"
)
class TestPPPoEClientSmallBufferChained(VppTestCase):
    """Chained-buffer CHAP-MD5 test where the MD5-hashed challenge itself spans two vlib_buffer_t segments."""

    extra_vpp_config = ["buffers", "{", "default data-size 256", "}"]

    @classmethod
    def setUpClass(cls):
        super(TestPPPoEClientSmallBufferChained, cls).setUpClass()
        try:
            cls.create_pg_interfaces(range(1))
            cls.pg0.admin_up()
            cls.pg0.config_ip4()
            cls.pg0.resolve_arp()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        super(TestPPPoEClientSmallBufferChained, cls).tearDownClass()

    def setUp(self):
        super(TestPPPoEClientSmallBufferChained, self).setUp()
        self.vapi.cli("clear pppoe client history orphan")

    def tearDown(self):
        try:
            self.delete_all_clients()
        finally:
            super(TestPPPoEClientSmallBufferChained, self).tearDown()

    def test_pppoe_chained_chap_challenge_value_spans_segments(self):
        """CHAP Challenge MD5 value bytes spanning across 256B vlib_buffer_t boundary must hash accurately."""

        ac_mac = "02:00:00:00:99:01"
        sid = 0x9901
        self.pg0.enable_capture()
        r = self.vapi.pppoeclient_add_del(
            is_add=True,
            sw_if_index=self.pg0.sw_if_index,
            host_uniq=self.HOST_UNIQ,
            username=self.AUTH_USERNAME,
            password=self.AUTH_PASSWORD,
        )
        self.assertEqual(r.retval, 0)
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padi)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pado(ac_mac, self.AC_NAME)])
        self.pg_start()
        self.pg0.wait_for_packet(timeout=10, filter_out_fn=self.is_not_padr)

        self.pg0.enable_capture()
        self.pg0.add_stream([self.make_pads(ac_mac, sid, self.AC_NAME)])
        self.pg_start()
        self.wait_for_client_session(sid)

        # Complete LCP requesting CHAP-MD5 so client enters AUTHENTICATE awaiting Challenge.
        _, lcp_id, lcp_opts = self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFREQ)
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFACK, lcp_id, lcp_opts
        )
        chap_opt = struct.pack("!BBHB", 3, 5, self.PPP_CHAP, 5)
        self.pg0.enable_capture()
        self.send_ppp_control(
            ac_mac, sid, self.PPP_LCP, self.PPP_CONFREQ, 0x91, chap_opt
        )
        self.wait_for_ppp_control(self.PPP_LCP, self.PPP_CONFACK, ident=0x91)

        # Build a 245B CHAP Challenge value:
        # Ethernet(14) + PPPoE(6) + PPP(2) + CHAP_HDR(4) + val_len(1) + 245B = 272B > 256B.
        # The last 16 bytes of the MD5-hashed challenge value sit strictly in segment #2.
        chap_id = 0x92
        challenge = bytes(((i * 37 + 11) & 0xFF) for i in range(245))
        chap_payload = (
            struct.pack("!BBH", 1, chap_id, 4 + 1 + len(challenge))
            + bytes([len(challenge)])
            + challenge
        )
        chap_pkt = self.make_ppp_session_packet(
            ac_mac, sid, self.PPP_CHAP, chap_payload
        )
        self.assertGreater(len(bytes(chap_pkt)), 256)

        self.pg0.enable_capture()
        self.pg0.add_stream([chap_pkt])
        self.pg_start()
        _, resp_id, resp_body = self.wait_for_ppp_control(
            self.PPP_CHAP, 2, ident=chap_id
        )
        self.assertEqual(resp_id, chap_id)
        self.assertEqual(resp_body[0], 16)
        expected_digest = hashlib.md5(
            bytes([chap_id]) + self.AUTH_PASSWORD.encode("ascii") + challenge
        ).digest()
        self.assertEqual(
            resp_body[1:17],
            expected_digest,
            "CHAP-MD5 digest failed when challenge value bytes crossed buffer segment boundary",
        )

        # CHAP Success advances client to NETWORK phase.
        self.send_ppp_control(ac_mac, sid, self.PPP_CHAP, 3, chap_id, b"ok")
        self.wait_for_condition(
            lambda: (
                "phase NETWORK" in self.vapi.cli("show pppoe client debug"),
                self.vapi.cli("show pppoe client debug"),
            ),
            "chained CHAP-MD5 reached phase NETWORK",
        )


for _attr_name, _attr_val in TestPPPoEClient.__dict__.items():
    if not _attr_name.startswith(("test_", "__", "setUp", "tearDown")):
        setattr(TestPPPoEClientSmallBufferChained, _attr_name, _attr_val)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
