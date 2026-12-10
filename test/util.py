"""test framework utilities"""

import glob
import ipaddress
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from socket import AF_INET6
import os.path
import platform
from copy import deepcopy
from collections import UserDict

import scapy.compat
from scapy.config import conf as scapy_conf
from scapy.layers.l2 import Ether
from scapy.layers.inet import IP
from scapy.layers.inet6 import (
    IPv6,
    IPv6ExtHdrFragment,
    IPv6ExtHdrRouting,
    IPv6ExtHdrHopByHop,
)
from scapy.packet import Raw
from scapy.themes import NoTheme
from scapy.utils import hexdump
from scapy.utils6 import in6_mactoifaceid

from io import BytesIO
from vpp_papi import mac_pton

# Set up an empty logger for the testcase that can be overridden as necessary
null_logger = logging.getLogger("VppTestCase.util")
null_logger.addHandler(logging.NullHandler())


def pr(packet):
    return packet.__repr__()


_HEXDUMP_ASCII = bytes(value if 32 <= value < 127 else ord(".") for value in range(256))


def packet_hexdump(packet):
    """Render the Scapy hexdump using byte operations for uncolored logs."""
    if type(scapy_conf.color_theme) is not NoTheme:
        return hexdump(packet, dump=True)

    data = scapy.compat.bytes_encode(packet)
    lines = []
    for offset in range(0, len(data), 16):
        block = data[offset : offset + 16]
        hex_bytes = block.hex(" ").upper()
        printable = block.translate(_HEXDUMP_ASCII).decode("ascii")
        lines.append(f"{offset:04x}  {hex_bytes:<47}  {printable}")
    return "\n".join(lines)


class PacketInfo:
    """Dual-mode packet formatter.

    When converted to str (e.g. by logger.error(), raise, f-string, or print()),
    produces the full hexdump + packet.show() output — identical to the old ppp().

    The brief() method produces a compact summary with raw hex bytes that can be
    expanded later by test/scripts/expand_ppp.py.

    The VPP test logger patches logger.debug() to call brief() automatically,
    so debug-level logging is ~9x faster while error-level logging retains full
    detail with zero changes to any of the 401 call sites.
    """

    __slots__ = ("headline", "packet")

    def __init__(self, headline, packet):
        self.headline = headline
        self.packet = packet

    def __str__(self):
        """Full output — used by logger.error(), raise, str(), f-string, etc."""
        return "%s\n%s\n\n%s\n" % (
            self.headline,
            packet_hexdump(self.packet),
            self.packet.show(dump=True),
        )

    def brief(self):
        """Summary + raw hex — used by logger.debug() via patched logger.

        Format: headline summary
                  [packet hex: __class__.__name__=ClassName: deadbeef...]

        The hex encoding is lossless — expand_ppp.py can reconstruct the full
        hexdump + show() output from the class name and raw bytes.
        """
        return "%s %s\n  [packet hex: __class__.__name__=%s: %s]\n" % (
            self.headline,
            self.packet.summary(),
            self.packet.__class__.__name__,
            bytes(self.packet).hex(),
        )


def ppp(headline, packet):
    """Return a PacketInfo object for dual-mode packet formatting.

    Callers do not need to change — PacketInfo.__str__() produces the same
    full output as before.  When passed to logger.debug(), the test framework
    automatically uses the fast brief() representation instead.
    """
    return PacketInfo(headline, packet)


def ppc(headline, capture, limit=10):
    """Return string containing ppp() printout for a capture.

    :param headline: printed as first line of output
    :param capture: packets to print
    :param limit: limit the print to # of packets
    """
    if not capture:
        return headline
    tail = ""
    if limit < len(capture):
        tail = "\nPrint limit reached, %s out of %s packets printed" % (
            limit,
            len(capture),
        )
    body = "".join(
        [
            str(ppp("Packet #%s:" % count, p))
            for count, p in zip(range(0, limit), capture)
        ]
    )
    return "%s\n%s%s" % (headline, body, tail)


def split_trace_by_node(trace, node):
    """Split "show trace" output by packet, filtered by node.

    Return the text that the node added to the trace of each packet that
    went through it, one string per packet.
    """
    res = []
    for packet in re.split(r"\nPacket \d+\n", trace)[1:]:
        text = None
        for line in packet.splitlines():
            m = re.match(r"^\d{2}:\d{2}:\d{2}:\d+: (\S+)$", line)
            if m:
                if text is not None:
                    break
                if m.group(1) == node:
                    text = []
            elif text is not None:
                text.append(line)
        if text is not None:
            res.append("\n".join(text))
    return res


def ip4_range(ip4, s, e):
    tmp = ip4.rsplit(".", 1)[0]
    return ("%s.%d" % (tmp, i) for i in range(s, e))


def mcast_ip_to_mac(ip):
    ip = ipaddress.ip_address(ip)
    if not ip.is_multicast:
        raise ValueError("Must be multicast address.")
    ip_as_int = int(ip)
    if ip.version == 4:
        mcast_mac = "01:00:5e:%02x:%02x:%02x" % (
            (ip_as_int >> 16) & 0x7F,
            (ip_as_int >> 8) & 0xFF,
            ip_as_int & 0xFF,
        )
    else:
        mcast_mac = "33:33:%02x:%02x:%02x:%02x" % (
            (ip_as_int >> 24) & 0xFF,
            (ip_as_int >> 16) & 0xFF,
            (ip_as_int >> 8) & 0xFF,
            ip_as_int & 0xFF,
        )
    return mcast_mac


# wrapper around scapy library function.
def mk_ll_addr(mac):
    euid = in6_mactoifaceid(str(mac))
    addr = "fe80::" + euid
    return addr


def ip6_normalize(ip6):
    return socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, ip6))


# Timestamp used for classifying core recency
_START_TIMESTAMP = time.time()


def _expand_core_pattern(pattern: str, vpp_pid: int | None, as_glob: bool) -> str:
    """Expand kernel core_pattern %-specifiers.

    %p is substituted when the VPP PID is known, so we pick up the core of
    the current VPP process rather than one left by a parallel or older
    suite. Specifiers whose values aren't known here (e.g. %e comm, %t time)
    become '*' when building a glob (as_glob=True) and are kept as-is
    otherwise; literal text is glob-escaped for the glob.
    """
    out = []
    for part in re.split(r"(%.)", pattern):
        if part == "%%":
            out.append(glob.escape("%") if as_glob else "%")
        elif part == "%p" and vpp_pid is not None:
            out.append(str(vpp_pid))
        elif len(part) == 2 and part[0] == "%":
            out.append("*" if as_glob else part)
        else:
            out.append(glob.escape(part) if as_glob else part)
    return "".join(out)


def get_core_path(tempdir: str, vpp_pid: int | None = None) -> str:
    pattern = get_core_pattern()
    if pattern.startswith("|"):
        # The kernel pipes the core to a handler (e.g. systemd-coredump)
        # instead of writing it to tempdir. When we've pulled it back out of
        # the handler's storage (see extract_coredumpctl_core) it lands here
        # as core.<pid>; otherwise there's nothing on disk to find.
        suffix = "*" if vpp_pid is None else str(vpp_pid)
        glob_pat = os.path.join(glob.escape(tempdir), "core." + suffix)
        fallback = os.path.join(tempdir, "core")
    else:
        # A relative pattern is resolved against VPP's cwd, which is tempdir;
        # an absolute one (e.g. /var/lib/vpp/vppcore.%e.%p) puts the core
        # outside tempdir, so os.path.join() keeps it as is.
        glob_pat = os.path.join(
            glob.escape(tempdir), _expand_core_pattern(pattern, vpp_pid, True)
        )
        fallback = os.path.join(tempdir, _expand_core_pattern(pattern, vpp_pid, False))
    matches = [m for m in glob.glob(glob_pat) if is_recent_core(m)]
    if matches:
        return max(matches, key=os.path.getmtime)
    # No core on disk yet — return the expected location so log messages still
    # show where one would be.
    return fallback


def is_recent_core(path: str) -> bool:
    """True if path is a regular file written during this test run."""
    try:
        return os.path.isfile(path) and os.path.getmtime(path) >= _START_TIMESTAMP - 1
    except OSError:
        return False


def is_core_present(tempdir: str, vpp_pid: int | None = None) -> bool:
    return is_recent_core(get_core_path(tempdir, vpp_pid))


def check_core_dir() -> str | None:
    """Ensure the kernel can write a VPP core where we will look for it.

    Returns a warning string if cores are likely to be lost, else None.

    With an absolute core_pattern, the kernel does not create missing
    directories and silently drops the core if it cannot write it, so no
    gdb backtrace ever makes it into the test logs. Create the directory,
    and warn if it cannot be created or is not writable due to permissions.
    """
    try:
        pattern = get_core_pattern()
    except OSError:
        return None
    if pattern.startswith("|") or not os.path.isabs(pattern):
        return None
    core_dir = os.path.dirname(pattern)
    if "%" in core_dir:
        return None
    try:
        os.makedirs(core_dir, exist_ok=True)
    except OSError as e:
        return (
            f"core_pattern is '{pattern}' but directory '{core_dir}' cannot be "
            f"created ({e.strerror}): VPP core files will not be written and "
            "no backtrace will be decoded into the test logs."
        )
    if not os.access(core_dir, os.W_OK | os.X_OK):
        return (
            f"core_pattern is '{pattern}' but directory '{core_dir}' is not "
            "writable: VPP core files will not be written and no backtrace "
            "will be decoded into the test logs."
        )
    return None


CORE_PATTERN_PROC = "/proc/sys/kernel/core_pattern"
CI_CORE_PATTERN = "/var/lib/vpp/vppcore.%e.%p"


def get_core_pattern():
    if platform.uname().system == "FreeBSD":
        import sysctl

        return sysctl.filter("kern.corefile")[0].value
    with open(CORE_PATTERN_PROC, "r") as f:
        corefmt = f.read().strip()
    if corefmt.startswith("|"):
        # A pipe handler owns the core; core_uses_pid doesn't apply and the
        # value is a command line, not a filename to massage.
        return corefmt
    with open("/proc/sys/kernel/core_uses_pid", "r") as f:
        uses_pid = f.read().strip() == "1"
    if uses_pid and "%p" not in corefmt:
        corefmt += ".%p"
    return corefmt


def set_ci_core_pattern() -> tuple[bool, str]:
    """Set core_pattern to CI_CORE_PATTERN in CI, as hs-test does.

    Returns (True, message) if core_pattern is CI_CORE_PATTERN on return,
    else (False, reason it was not set).

    A core_pattern that pipes cores to a handler does not leave
    a core file for gdb to decode, so set the same pattern as
    test/hs-test/Makefile (.set-core-pattern).
    """
    if not os.environ.get("GITHUB_REPO_URL"):
        return False, "not running in CI (GITHUB_REPO_URL unset)"
    try:
        with open(CORE_PATTERN_PROC, "r") as f:
            current = f.read().strip()
        if current == CI_CORE_PATTERN:
            return True, f"core_pattern is '{current}'"
        with open(CORE_PATTERN_PROC, "w") as f:
            f.write(CI_CORE_PATTERN)
    except OSError as e:
        return (
            False,
            f"OSError raised while opening, reading or writing {CORE_PATTERN_PROC}: "
            f"{e.strerror}",
        )
    return True, f"core_pattern changed from '{current}' to '{CI_CORE_PATTERN}'"


def uses_coredumpctl():
    """True if the kernel pipes cores to systemd-coredump."""
    pattern = get_core_pattern()
    return pattern.startswith("|") and "systemd-coredump" in pattern


# Signals whose default action dumps core; a VPP process exiting with one of
# these (Popen.returncode == -signum) crashed and should have produced a core.
_CORE_SIGNALS = frozenset(
    {
        signal.SIGQUIT,
        signal.SIGILL,
        signal.SIGABRT,
        signal.SIGFPE,
        signal.SIGSEGV,
        getattr(signal, "SIGBUS", signal.SIGSEGV),
        getattr(signal, "SIGSYS", signal.SIGSEGV),
        getattr(signal, "SIGTRAP", signal.SIGSEGV),
    }
)


def died_with_core_signal(returncode):
    """Whether a Popen.returncode reflects death by a core-dumping signal."""
    return returncode is not None and returncode < 0 and -returncode in _CORE_SIGNALS


def extract_coredumpctl_core(logger, tempdir, vpp_pid, timeout=30, wait=True):
    """Materialize a systemd-coredump-managed core into tempdir.

    With core_pattern piping to systemd-coredump the kernel writes nothing to
    tempdir, so the framework's file-based detection and gdb decoding find
    nothing. Use coredumpctl to dump the (decompressed) core for vpp_pid into
    tempdir/core.<pid> so the rest of the machinery treats it like any other
    on-disk core. Returns the path on success, else None.

    When wait is True the caller knows a crash happened (e.g. VPP died from a
    core-dumping signal) but systemd-coredump records the dump asynchronously,
    so we retry up to timeout for the entry to appear and treat its continued
    absence as an error. When wait is False the caller is only speculating a
    core might exist (e.g. a suite winding down under FAILFAST), so "no such
    coredump" is the expected, quiet outcome rather than a failure.
    """
    if vpp_pid is None:
        return None
    coredumpctl = shutil.which("coredumpctl")
    if coredumpctl is None:
        logger.error(
            "Cannot retrieve core for pid %s: core_pattern pipes to "
            "systemd-coredump but coredumpctl is not on PATH.",
            vpp_pid,
        )
        return None
    cmd = [coredumpctl, "dump", str(vpp_pid), "--output"]
    # Reading the journal / coredump storage needs root; the runner is
    # typically unprivileged (as it is for the gdb attach helpers), so reach
    # for passwordless sudo. -n fails fast with a clear error instead of
    # blocking on a password prompt in a non-interactive run.
    sudo = None
    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if sudo is not None:
            cmd = [sudo, "-n"] + cmd
    out_path = os.path.join(tempdir, "core.%d" % vpp_pid)
    if os.path.isfile(out_path):
        return out_path
    deadline = time.monotonic() + timeout
    last_err = ""
    while True:
        proc = subprocess.run(
            cmd + [out_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        if proc.returncode == 0 and os.path.isfile(out_path):
            if sudo is not None:
                # coredumpctl wrote the dump as root (mode 0600); hand it back
                # to the runner so the downstream gdb/file/gzip and tempdir
                # cleanup can read and remove it.
                subprocess.run(
                    [
                        sudo,
                        "-n",
                        "chown",
                        "%d:%d" % (os.getuid(), os.getgid()),
                        out_path,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            logger.error(
                "Extracted core for pid %s from systemd-coredump to %s",
                vpp_pid,
                out_path,
            )
            return out_path
        last_err = proc.stderr.decode(errors="replace").strip()
        # "No match found" just means systemd-coredump has no entry for this
        # pid - either it hasn't recorded the crash yet (keep waiting) or
        # there was no crash at all (the common case when wait is False).
        no_core = "no match" in last_err.lower() or "no coredump" in last_err.lower()
        if not no_core:
            # A real failure (missing privileges, sudo password required, a
            # broken dump): worth reporting, and retrying won't fix it.
            logger.error(
                "coredumpctl could not dump core for pid %s: %s", vpp_pid, last_err
            )
            break
        if not wait or time.monotonic() >= deadline:
            if wait:
                logger.error(
                    "Gave up after %ds waiting for systemd-coredump to record "
                    "a core for pid %s.",
                    timeout,
                    vpp_pid,
                )
            else:
                logger.debug("No systemd-coredump entry for pid %s", vpp_pid)
            break
        time.sleep(1)
    # Don't leave a half-written dump behind to confuse detection.
    if os.path.isfile(out_path):
        try:
            os.remove(out_path)
        except OSError:
            pass
    return None


def check_core_path(logger, core_path):
    corefmt = get_core_pattern()
    if not corefmt.startswith("|"):
        return
    if "systemd-coredump" in corefmt:
        # Handled by extract_coredumpctl_core(); nothing to warn about.
        logger.error("   core dumps are routed through systemd-coredump")
        return
    logger.error(
        "WARNING: redirecting the core dump through a"
        " filter may result in truncated dumps."
    )
    logger.error(
        "   You may want to check the filter settings"
        " or uninstall it and edit the"
        " /proc/sys/kernel/core_pattern accordingly."
    )
    logger.error("   current core pattern is: %s" % corefmt)


class NumericConstant:
    desc_dict = {}

    def __init__(self, value):
        self._value = value

    def __int__(self):
        return self._value

    def __long__(self):
        return self._value

    def __str__(self):
        if self._value in self.desc_dict:
            return self.desc_dict[self._value]
        return ""


class Host:
    """Generic test host "connected" to VPPs interface."""

    @property
    def mac(self):
        """MAC address"""
        return self._mac

    @property
    def bin_mac(self):
        """MAC address"""
        return mac_pton(self._mac)

    @property
    def ip4(self):
        """IPv4 address - string"""
        return self._ip4

    @property
    def ip4n(self):
        """IPv4 address of remote host - raw, suitable as API parameter."""
        return socket.inet_pton(socket.AF_INET, self._ip4)

    @property
    def ip6(self):
        """IPv6 address - string"""
        return self._ip6

    @property
    def ip6n(self):
        """IPv6 address of remote host - raw, suitable as API parameter."""
        return socket.inet_pton(socket.AF_INET6, self._ip6)

    @property
    def ip6_ll(self):
        """IPv6 link-local address - string"""
        return self._ip6_ll

    @property
    def ip6n_ll(self):
        """IPv6 link-local address of remote host -
        raw, suitable as API parameter."""
        return socket.inet_pton(socket.AF_INET6, self._ip6_ll)

    def __eq__(self, other):
        if isinstance(other, Host):
            return (
                self.mac == other.mac
                and self.ip4 == other.ip4
                and self.ip6 == other.ip6
                and self.ip6_ll == other.ip6_ll
            )
        else:
            return False

    def __ne__(self, other):
        return not self.__eq__(other)

    def __repr__(self):
        return "Host { mac:%s ip4:%s ip6:%s ip6_ll:%s }" % (
            self.mac,
            self.ip4,
            self.ip6,
            self.ip6_ll,
        )

    def __hash__(self):
        return hash(self.__repr__())

    def __init__(self, mac=None, ip4=None, ip6=None, ip6_ll=None):
        self._mac = mac
        self._ip4 = ip4
        self._ip6 = ip6
        self._ip6_ll = ip6_ll


class L4_Conn:
    """L4 'connection' tied to two VPP interfaces"""

    def __init__(self, testcase, if1, if2, af, l4proto, port1, port2):
        self.testcase = testcase
        self.ifs = [None, None]
        self.ifs[0] = if1
        self.ifs[1] = if2
        self.address_family = af
        self.l4proto = l4proto
        self.ports = [None, None]
        self.ports[0] = port1
        self.ports[1] = port2
        self

    def pkt(self, side, l4args={}, payload="x"):
        is_ip6 = 1 if self.address_family == AF_INET6 else 0
        s0 = side
        s1 = 1 - side
        src_if = self.ifs[s0]
        dst_if = self.ifs[s1]
        layer_3 = [
            IP(src=src_if.remote_ip4, dst=dst_if.remote_ip4),
            IPv6(src=src_if.remote_ip6, dst=dst_if.remote_ip6),
        ]
        merged_l4args = {"sport": self.ports[s0], "dport": self.ports[s1]}
        merged_l4args.update(l4args)
        p = (
            Ether(dst=src_if.local_mac, src=src_if.remote_mac)
            / layer_3[is_ip6]
            / self.l4proto(**merged_l4args)
            / Raw(payload)
        )
        return p

    def send(self, side, flags=None, payload=""):
        l4args = {}
        if flags is not None:
            l4args["flags"] = flags
        self.ifs[side].add_stream(self.pkt(side, l4args=l4args, payload=payload))
        self.ifs[1 - side].enable_capture()
        self.testcase.pg_start()

    def recv(self, side):
        p = self.ifs[side].wait_for_packet(1)
        return p

    def send_through(self, side, flags=None, payload=""):
        self.send(side, flags, payload)
        p = self.recv(1 - side)
        return p

    def send_and_assert_no_replies(self, side: int):
        """Send from the given side and assert that no replies are captured."""
        self.testcase.send_and_assert_no_replies(self.ifs[side], [self.pkt(side)])

    def send_pingpong(self, side, flags1=None, flags2=None):
        p1 = self.send_through(side, flags1)
        p2 = self.send_through(1 - side, flags2)
        return [p1, p2]


class L4_CONN_SIDE:
    L4_CONN_SIDE_ZERO = 0
    L4_CONN_SIDE_ONE = 1


def fragment_rfc791(packet, fragsize, logger=null_logger):
    """
    Fragment an IPv4 packet per RFC 791
    :param packet: packet to fragment
    :param fragsize: size at which to fragment
    :note: IP options are not supported
    :returns: list of fragments
    """
    logger.debug(ppp("Fragmenting packet:", packet))
    packet = packet.__class__(scapy.compat.raw(packet))  # recalc. all values
    if len(packet[IP].options) > 0:
        raise Exception("Not implemented")
    if len(packet) <= fragsize:
        return [packet]

    pre_ip_len = len(packet) - len(packet[IP])
    ip_header_len = packet[IP].ihl * 4
    hex_packet = scapy.compat.raw(packet)
    hex_headers = hex_packet[: (pre_ip_len + ip_header_len)]
    hex_payload = hex_packet[(pre_ip_len + ip_header_len) :]

    pkts = []
    ihl = packet[IP].ihl
    otl = len(packet[IP])
    nfb = int((fragsize - pre_ip_len - ihl * 4) / 8)
    fo = packet[IP].frag

    p = packet.__class__(hex_headers + hex_payload[: nfb * 8])
    p[IP].flags = "MF"
    p[IP].frag = fo
    p[IP].len = ihl * 4 + nfb * 8
    del p[IP].chksum
    pkts.append(p)

    p = packet.__class__(hex_headers + hex_payload[nfb * 8 :])
    p[IP].len = otl - nfb * 8
    p[IP].frag = fo + nfb
    del p[IP].chksum

    more_fragments = fragment_rfc791(p, fragsize, logger)
    pkts.extend(more_fragments)

    return pkts


def fragment_rfc8200(packet, identification, fragsize, logger=null_logger):
    """
    Fragment an IPv6 packet per RFC 8200
    :param packet: packet to fragment
    :param fragsize: size at which to fragment
    :note: IP options are not supported
    :returns: list of fragments
    """
    packet = packet.__class__(scapy.compat.raw(packet))  # recalc. all values
    if len(packet) <= fragsize:
        return [packet]
    logger.debug(ppp("Fragmenting packet:", packet))
    pkts = []
    counter = 0
    routing_hdr = None
    hop_by_hop_hdr = None
    upper_layer = None
    seen_ipv6 = False
    ipv6_nr = -1
    l = packet.getlayer(counter)
    while l is not None:
        if l.__class__ is IPv6:
            if seen_ipv6:
                # ignore 2nd IPv6 header and everything below..
                break
            ipv6_nr = counter
            seen_ipv6 = True
        elif l.__class__ is IPv6ExtHdrFragment:
            raise Exception("Already fragmented")
        elif l.__class__ is IPv6ExtHdrRouting:
            routing_hdr = counter
        elif l.__class__ is IPv6ExtHdrHopByHop:
            hop_by_hop_hdr = counter
        elif (
            seen_ipv6
            and not upper_layer
            and not l.__class__.__name__.startswith("IPv6ExtHdr")
        ):
            upper_layer = counter
        counter = counter + 1
        l = packet.getlayer(counter)

    logger.debug(
        "Layers seen: IPv6(#%s), Routing(#%s), HopByHop(#%s), upper(#%s)"
        % (ipv6_nr, routing_hdr, hop_by_hop_hdr, upper_layer)
    )

    if upper_layer is None:
        raise Exception("Upper layer header not found in IPv6 packet")

    last_per_fragment_hdr = ipv6_nr
    if routing_hdr is None:
        if hop_by_hop_hdr is not None:
            last_per_fragment_hdr = hop_by_hop_hdr
    else:
        last_per_fragment_hdr = routing_hdr
    logger.debug("Last per-fragment hdr is #%s" % (last_per_fragment_hdr))

    per_fragment_headers = packet.copy()
    per_fragment_headers[last_per_fragment_hdr].remove_payload()
    logger.debug(ppp("Per-fragment headers:", per_fragment_headers))

    ext_and_upper_layer = packet.getlayer(last_per_fragment_hdr)[1]
    hex_payload = scapy.compat.raw(ext_and_upper_layer)
    logger.debug("Payload length is %s" % len(hex_payload))
    logger.debug(ppp("Ext and upper layer:", ext_and_upper_layer))

    fragment_ext_hdr = IPv6ExtHdrFragment()
    logger.debug(ppp("Fragment header:", fragment_ext_hdr))

    len_ext_and_upper_layer_payload = len(ext_and_upper_layer.payload)
    if not len_ext_and_upper_layer_payload and hasattr(ext_and_upper_layer, "data"):
        len_ext_and_upper_layer_payload = len(ext_and_upper_layer.data)
    # Handle Raw layer (e.g. DCCP, UDP-Lite) which stores data in .load
    if not len_ext_and_upper_layer_payload and isinstance(ext_and_upper_layer, Raw):
        len_ext_and_upper_layer_payload = len(ext_and_upper_layer.load)

    if (
        len(per_fragment_headers)
        + len(fragment_ext_hdr)
        + len(ext_and_upper_layer)
        - len_ext_and_upper_layer_payload
        > fragsize
    ):
        raise Exception(
            "Cannot fragment this packet - MTU too small "
            "(%s, %s, %s, %s, %s)"
            % (
                len(per_fragment_headers),
                len(fragment_ext_hdr),
                len(ext_and_upper_layer),
                len_ext_and_upper_layer_payload,
                fragsize,
            )
        )

    orig_nh = packet[IPv6].nh
    p = per_fragment_headers
    del p[IPv6].plen
    del p[IPv6].nh
    p = p / fragment_ext_hdr
    del p[IPv6ExtHdrFragment].nh
    first_payload_len_nfb = int((fragsize - len(p)) / 8)
    p = p / Raw(hex_payload[: first_payload_len_nfb * 8])
    del p[IPv6].plen
    p[IPv6ExtHdrFragment].nh = orig_nh
    p[IPv6ExtHdrFragment].id = identification
    p[IPv6ExtHdrFragment].offset = 0
    p[IPv6ExtHdrFragment].m = 1
    p = p.__class__(scapy.compat.raw(p))
    logger.debug(ppp("Fragment %s:" % len(pkts), p))
    pkts.append(p)
    offset = first_payload_len_nfb * 8
    logger.debug("Offset after first fragment: %s" % offset)
    while len(hex_payload) > offset:
        p = per_fragment_headers
        del p[IPv6].plen
        del p[IPv6].nh
        p = p / fragment_ext_hdr
        del p[IPv6ExtHdrFragment].nh
        l_nfb = int((fragsize - len(p)) / 8)
        p = p / Raw(hex_payload[offset : offset + l_nfb * 8])
        p[IPv6ExtHdrFragment].nh = orig_nh
        p[IPv6ExtHdrFragment].id = identification
        p[IPv6ExtHdrFragment].offset = int(offset / 8)
        p[IPv6ExtHdrFragment].m = 1
        p = p.__class__(scapy.compat.raw(p))
        logger.debug(ppp("Fragment %s:" % len(pkts), p))
        pkts.append(p)
        offset = offset + l_nfb * 8

    pkts[-1][IPv6ExtHdrFragment].m = 0  # reset more-flags in last fragment

    return pkts


def reassemble4_core(listoffragments, return_ip):
    buffer = BytesIO()
    first = listoffragments[0]
    buffer.seek(20)
    for pkt in listoffragments:
        buffer.seek(pkt[IP].frag * 8)
        buffer.write(bytes(pkt[IP].payload))
    first.len = len(buffer.getvalue()) + 20
    first.flags = 0
    del first.chksum
    if return_ip:
        header = bytes(first[IP])[:20]
        return first[IP].__class__(header + buffer.getvalue())
    else:
        header = bytes(first[Ether])[:34]
        return first[Ether].__class__(header + buffer.getvalue())


def reassemble4_ether(listoffragments):
    return reassemble4_core(listoffragments, False)


def reassemble4(listoffragments):
    return reassemble4_core(listoffragments, True)


class UnexpectedPacketError(Exception):
    def __init__(self, packet, msg=""):
        self.packet = packet
        self.msg = msg

    def __str__(self):
        return f"\nUnexpected packet:\n{pr(self.packet)}{self.msg}"


def recursive_dict_merge(dict_base, dict_update):
    """Recursively merge base dict with update dict, return merged dict"""
    for key in dict_update:
        if key in dict_base:
            if type(dict_update[key]) is dict:
                dict_base[key] = recursive_dict_merge(dict_base[key], dict_update[key])
            else:
                dict_base[key] = dict_update[key]
        else:
            dict_base[key] = dict_update[key]
    return dict_base


class StatsDiff(UserDict):
    """
    Diff dictionary is a dictionary of dictionaries of interesting stats:

        diff_dictionary =
        {
            "err" : { '/error/counter1' : 4, },
            sw_if_index1 : { '/stat/segment/counter1' : 5,
                             '/stat/segment/counter2' : 6,
                           },
            sw_if_index2 : { '/stat/segment/counter1' : 7,
                           },
        }

    It describes a per sw-if-index diffset, where each key is stat segment
    path and value is the expected change for that counter for sw-if-index.
    Special case string "err" is used for error counters, which are not per
    sw-if-index.
    """

    __slots__ = ()  # prevent setting properties to act like a dictionary

    def __init__(self, data):
        super().__init__(data)

    def __or__(self, other):
        return recursive_dict_merge(deepcopy(self.data), other)
