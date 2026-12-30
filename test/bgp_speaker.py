# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Russell McConnachie

"""A TCP endpoint on a packet generator interface, and a BGP speaker on it

They send what a test wants to send, also what VPP does not send itself, and
collect what VPP sends.
"""

import os
import struct
from ipaddress import ip_network

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw


class TcpPeer:
    """One TCP connection between a host of a pg interface and VPP"""

    MSS = 1400

    # each connection has its own port, VPP may still know the last one
    next_port = 40000

    def __init__(self, test, intf, host=None, sport=None, dport=179):
        self.test = test
        self.intf = intf
        self.host = host or intf.remote_hosts[0]
        if sport is None:
            sport = TcpPeer.next_port
            TcpPeer.next_port += 1
        self.sport = sport
        self.dport = dport
        self.seq = 1000
        self.ack = 0
        self.rx = b""
        self.is_open = False
        self.is_closed = False
        # of what VPP sent on the interface, which all its endpoints share
        if not hasattr(intf, "tcp_log"):
            intf.tcp_log = []
            intf.tcp_file = intf.tcp_test = None
        # what VPP sent before is not for this one, it may not be read yet
        self._collect()
        self.n_seen = len(intf.tcp_log)
        test.tcp_peers = getattr(test, "tcp_peers", []) + [self]

    def _packet(self, flags, data=b"", options=None):
        return (
            Ether(src=self.host.mac, dst=self.intf.local_mac)
            / IP(src=self.host.ip4, dst=self.intf.local_ip4, ttl=255)
            / TCP(
                sport=self.sport,
                dport=self.dport,
                flags=flags,
                seq=self.seq,
                ack=self.ack,
                window=65535,
                options=options or [],
            )
            / Raw(data)
        )

    def _exchange(self, pkts, time):
        """sends the packets, returns the segments of the connection which VPP
        sends in the time"""
        self._capture()
        if pkts:
            self.intf.add_stream(pkts)
            self.test.pg_start(trace=False)
        self.test.virtual_sleep(time)
        self._collect()
        return self._seen()

    def _capture(self):
        """captures from now on. There is one capture in a test, a new one would
        miss what VPP sends in between"""
        self._collect()
        if self.intf.tcp_test != self.test.id():
            self.intf.enable_capture()
            self.intf.tcp_test = self.test.id()
            self.intf.tcp_file = None

    def _file(self):
        """the capture, at the packet after the last one read. It stays open, a
        new file does not get its inode then."""
        f = self.intf.tcp_file
        try:
            if f and os.fstat(f.fileno()).st_ino == os.stat(self.intf.out_path).st_ino:
                return f
            new = open(self.intf.out_path, "rb")
        except FileNotFoundError:
            return None
        if f:
            f.close()
        new.seek(24)
        self.intf.tcp_file = new
        return new

    def _collect(self):
        """the packets which are new in the capture go to the log"""
        old = self.intf.tcp_file
        if old:
            self._read_capture(old)
        f = self._file()
        if f and f is not old:
            self._read_capture(f)

    def _read_capture(self, f):
        pos = f.tell()
        data = f.read()
        # each has a header with its length, the last one may not be complete
        while len(data) >= 16:
            n = 16 + struct.unpack("=I", data[8:12])[0]
            if len(data) < n:
                break
            p, data = Ether(data[16:n]), data[n:]
            pos += n
            if p.haslayer(TCP):
                self.intf.tcp_log.append(p)
        f.seek(pos)

    def _seen(self):
        """the new segments of the connection"""
        rx = self.intf.tcp_log[self.n_seen :]
        self.n_seen += len(rx)
        return [
            p[TCP]
            for p in rx
            if p.haslayer(TCP)
            and p[IP].dst == self.host.ip4
            and p[TCP].dport == self.sport
            and p[TCP].sport == self.dport
        ]

    def _input(self, segments):
        """returns True if there is something to acknowledge"""
        got = False
        for t in segments:
            if t.flags.R:
                self.is_open = False
                self.is_closed = True
                continue
            data = bytes(t.payload)[: self._len(t)]
            if t.seq == self.ack:
                self.rx += data
                self.ack = (self.ack + len(data)) % 2**32
                if t.flags.F:
                    self.ack = (self.ack + 1) % 2**32
                    self.is_closed = True
            got |= bool(data) or t.flags.F
        return got

    @staticmethod
    def _len(t):
        ip = t.underlayer
        return ip.len - ip.ihl * 4 - t.dataofs * 4

    def connect(self):
        """opens the connection to VPP, returns False if VPP refuses it"""
        syn = self._packet("S", options=[("MSS", self.MSS)])
        for _ in range(10):
            for t in self._exchange([syn], 0.1):
                if t.flags.S and t.flags.A:
                    self.seq += 1
                    self.ack = t.seq + 1
                    self.is_open = True
                    self._input(self._exchange([self._packet("A")], 0.05))
                    return True
                if t.flags.R:
                    return False
        return False

    def accept(self, port, timeout=30):
        """waits for a connection of VPP to the port"""
        self.sport = port
        for _ in range(int(timeout / 0.5)):
            self._capture()
            self.test.virtual_sleep(0.5)
            self._collect()
            new = self.intf.tcp_log[self.n_seen :]
            self.n_seen += len(new)
            for p in new:
                if (
                    p[TCP].dport != port
                    or p[IP].dst != self.host.ip4
                    or p[TCP].flags != "S"
                ):
                    continue
                # VPP may still have the last one
                if self.ack:
                    self.reset()
                self.dport = p[TCP].sport
                self.ack = p[TCP].seq + 1
                self.rx = b""
                self.is_closed = False
                synack = self._packet("SA", options=[("MSS", self.MSS)])
                self.seq += 1
                self.is_open = True
                self._input(self._exchange([synack], 0.1))
                return True
        return False

    def poll(self, time=0.1):
        """collects what VPP sends"""
        if self._input(self._exchange([self._packet("A")], time)):
            self._input(self._exchange([self._packet("A")], 0.01))

    def send(self, data):
        """sends the data"""
        pkts = []
        for i in range(0, len(data), self.MSS):
            part = data[i : i + self.MSS]
            pkts.append(self._packet("PA", part))
            self.seq = (self.seq + len(part)) % 2**32
            # the window of VPP is much larger than these
            if len(pkts) == 32:
                self._input(self._exchange(pkts, 0.02))
                pkts = []
        self._input(self._exchange(pkts, 0.05))

    def reset(self):
        """the connection fails"""
        self._exchange([self._packet("RA")], 0.1)
        self.is_open = False

    @staticmethod
    def reset_all(test):
        """resets the connections of the test, VPP would send what they did not
        acknowledge again, in the next test"""
        for peer in getattr(test, "tcp_peers", []):
            # it was connected
            if peer.ack:
                peer.reset()


class RtrCache(TcpPeer):
    """an RTR cache, RFC 8210, or RFC 6810 with version 0, for one router"""

    SESSION = 4242
    RESPONSE, IP4_PREFIX, END_OF_DATA, CACHE_RESET, ERROR = 3, 4, 7, 8, 10

    def __init__(self, test, intf, host, vrps=(), version=1, expire=600):
        super().__init__(test, intf, host)
        self.vrps = set(vrps)
        self.version = version
        self.expire = expire
        self.serial = 1
        # serial: (added, removed) to get to the next one
        self.history = {}
        self.queries = []

    def pdu(self, kind, session=0, body=b"", version=None):
        v = self.version if version is None else version
        return struct.pack("!BBHI", v, kind, session, 8 + len(body)) + body

    def prefix(self, vrp, is_add):
        addr, length, max_length, asn = vrp
        body = struct.pack("!BBBB", is_add, length, max_length, 0)
        body += bytes(int(x) for x in addr.split(".")) + struct.pack("!I", asn)
        return self.pdu(self.IP4_PREFIX, body=body)

    def change(self, add=(), remove=(), keep=True):
        """new VRPs, the router is told that there are some"""
        if keep:
            self.history[self.serial] = (add, remove)
        self.vrps = (self.vrps - set(remove)) | set(add)
        self.serial += 1
        self.send(self.pdu(0, self.SESSION, struct.pack("!I", self.serial)))

    def _data(self, add, remove):
        r = self.pdu(self.RESPONSE, self.SESSION)
        r += b"".join(self.prefix(v, 1) for v in add)
        r += b"".join(self.prefix(v, 0) for v in remove)
        end = struct.pack("!I", self.serial)
        if self.version:
            end += struct.pack("!III", 3600, 600, self.expire)
        return r + self.pdu(self.END_OF_DATA, self.SESSION, end)

    def serve(self):
        """answers the queries of the router"""
        self.poll(0.3)
        while len(self.rx) >= 8:
            version, kind, _, n = struct.unpack("!BBHI", self.rx[:8])
            body, self.rx = self.rx[8:n], self.rx[n:]
            self.queries.append(({1: "serial", 2: "reset"}.get(kind, kind), version))
            if version > self.version:
                text = b"version 1 is not supported"
                body = struct.pack("!II", 0, len(text)) + text
                self.send(self.pdu(self.ERROR, 4, body))
                continue
            if kind == 2:
                self.send(self._data(sorted(self.vrps), []))
                continue
            serial = struct.unpack("!I", body)[0]
            if serial != self.serial and serial not in self.history:
                self.send(self.pdu(self.CACHE_RESET))
                continue
            add, remove = [], []
            for i in range(serial, self.serial):
                add += self.history[i][0]
                remove += self.history[i][1]
            self.send(self._data(add, remove))
        self.poll(0.1)


OPEN, UPDATE, NOTIFICATION, KEEPALIVE, ROUTE_REFRESH = 1, 2, 3, 4, 5

CAP_MP, CAP_ROUTE_REFRESH, CAP_EXT_MSG = 1, 2, 6
CAP_GR, CAP_AS4, CAP_ADD_PATH, CAP_ENHANCED_RR, CAP_LLGR = 64, 65, 69, 70, 71

BORR, EORR = 1, 2


def attr(flags, code, value):
    """a path attribute"""
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, code, len(value)) + value
    return struct.pack("!BBB", flags, code, len(value)) + value


def nlri(prefixes):
    """IPv4 prefixes"""
    r = b""
    for p in prefixes:
        n = ip_network(p)
        r += bytes([n.prefixlen]) + n.network_address.packed[: (n.prefixlen + 7) // 8]
    return r


def parse_nlri(data):
    prefixes = []
    while data:
        n = (data[0] + 7) // 8
        addr = data[1 : 1 + n] + bytes(4 - n)
        prefixes.append(f"{'.'.join(str(x) for x in addr)}/{data[0]}")
        data = data[1 + n :]
    return prefixes


class BmpStation(TcpPeer):
    """a BMP station, RFC 7854"""

    ROUTES, STATS, DOWN, UP, INIT, TERM = range(6)

    def __init__(self, test, intf, host):
        super().__init__(test, intf, host)
        self.msgs = []

    def read(self, time=0.3):
        """the new messages, a dict each"""
        new = []
        for _ in range(3):
            self.poll(time / 3)
        while len(self.rx) >= 6:
            version, n, kind = struct.unpack("!BIB", self.rx[:6])
            self.test.assertEqual(version, 3)
            if len(self.rx) < n:
                break
            body, self.rx = self.rx[6:n], self.rx[n:]
            m = {"kind": kind}
            if kind < self.INIT:
                h, body = body[:42], body[42:]
                m["type"], m["flags"], m["rd"] = h[0], h[1], h[2:10]
                m["peer"] = ".".join(str(x) for x in h[22:26])
                m["asn"] = struct.unpack("!I", h[26:30])[0]
                m["id"] = ".".join(str(x) for x in h[30:34])
            m["body"] = body
            new.append(m)
        self.msgs += new
        return new


class BgpSpeaker(TcpPeer):
    """a BGP speaker with IPv4 unicast"""

    def __init__(self, test, intf, asn, host=None, router_id=None, **kwargs):
        super().__init__(test, intf, host, **kwargs)
        self.asn = asn
        self.router_id = router_id or self.host.ip4
        self.routes = {}
        self.events = []
        self.open = None
        self.notification = None

    def message(self, kind, body=b""):
        return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body

    def start(self, caps=(), hold_time=90):
        """connects and exchanges the OPENs, caps are (code, value)"""
        if not self.connect():
            return False
        caps = [
            (CAP_MP, struct.pack("!HBB", 1, 0, 1)),
            (CAP_ROUTE_REFRESH, b""),
            (CAP_AS4, struct.pack("!I", self.asn)),
        ] + list(caps)
        c = b"".join(bytes([code, len(v)]) + v for code, v in caps)
        body = struct.pack("!BHH", 4, min(self.asn, 23456), hold_time)
        body += bytes(int(x) for x in self.router_id.split("."))
        body += bytes([len(c) + 2, 2, len(c)]) + c
        self.send(self.message(OPEN, body) + self.message(KEEPALIVE))
        self.read(0.3)
        return self.notification is None and self.open is not None

    def read(self, time=0.3):
        """handles the messages of VPP"""
        for _ in range(3):
            self.poll(time / 3)
        while len(self.rx) >= 19:
            n, kind = struct.unpack("!HB", self.rx[16:19])
            if len(self.rx) < n:
                break
            body, self.rx = self.rx[19:n], self.rx[n:]
            self._message(kind, body)

    def _message(self, kind, body):
        if kind == OPEN:
            self.open = body
        elif kind == NOTIFICATION:
            self.notification = (body[0], body[1], body[2:])
        elif kind == ROUTE_REFRESH:
            self.events.append({0: "refresh", 1: "borr", 2: "eorr"}[body[2]])
        elif kind == UPDATE:
            self._update(body)

    def _update(self, body):
        n = struct.unpack("!H", body[:2])[0]
        withdrawn, body = parse_nlri(body[2 : 2 + n]), body[2 + n :]
        n = struct.unpack("!H", body[:2])[0]
        a, reach = body[2 : 2 + n], parse_nlri(body[2 + n :])
        attrs = {}
        while a:
            if a[0] & 0x10:
                n = struct.unpack("!H", a[2:4])[0]
                attrs[a[1]], a = a[4 : 4 + n], a[4 + n :]
            else:
                attrs[a[1]], a = a[3 : 3 + a[2]], a[3 + a[2] :]
        for p in withdrawn:
            self.routes.pop(p, None)
            self.events.append(f"-{p}")
        for p in reach:
            self.routes[p] = attrs
            self.events.append(f"+{p}")
        if not withdrawn and not reach and not attrs:
            self.events.append("eor")

    def capabilities(self):
        """{code: value} of the OPEN of VPP"""
        r, c = {}, self.open[12:]
        while c:
            r[c[0]] = c[2 : 2 + c[1]]
            c = c[2 + c[1] :]
        return r

    def as_path(self, prefix):
        """the ASNs of the path of the route"""
        r, p = [], self.routes[prefix][2]
        while p:
            r += struct.unpack(f"!{p[1]}I", p[2 : 2 + 4 * p[1]])
            p = p[2 + 4 * p[1] :]
        return r

    def advertise(self, prefixes, as_path=None, communities=(), extra=b""):
        """sends routes, as_path begins with the own AS if it is not given"""
        path = [self.asn] if as_path is None else as_path
        seg = b""
        if path:
            seg = struct.pack(f"!BB{len(path)}I", 2, len(path), *path)
        a = attr(0x40, 1, b"\x00") + attr(0x40, 2, seg)
        a += attr(0x40, 3, bytes(int(x) for x in self.host.ip4.split(".")))
        if communities:
            c = struct.pack(f"!{len(communities)}I", *communities)
            a += attr(0xC0, 8, c)
        a += extra
        body = struct.pack("!HH", 0, len(a)) + a + nlri(prefixes)
        self.send(self.message(UPDATE, body))

    def withdraw(self, prefixes):
        n = nlri(prefixes)
        self.send(self.message(UPDATE, struct.pack("!H", len(n)) + n + b"\0\0"))

    def end_of_rib(self):
        self.send(self.message(UPDATE, b"\0\0\0\0"))

    def refresh(self, subtype=0):
        self.send(self.message(ROUTE_REFRESH, struct.pack("!HBB", 1, subtype, 1)))
