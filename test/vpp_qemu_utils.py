#!/usr/bin/env python

# Utility functions for QEMU tests ##

from collections.abc import Iterator
from contextlib import contextmanager
import subprocess
import os
import time
import random
import string
import json
import shlex
from filelock import FileLock, Timeout as FileLockTimeout
from multiprocessing import Process

NETWORK_COMMAND_TIMEOUT = 30
_fixture_random = random.SystemRandom()


def network_fixture_suffix():
    """Generate a short name suffix independently of the test seed."""
    return "".join(_fixture_random.choices(string.ascii_lowercase + string.digits, k=8))


def _net_helper_lock_owner(lock_path: str) -> str | None:
    """Return the kernel's current flock owner PID, if visible."""
    try:
        inode = os.stat(lock_path)
        with open("/proc/locks") as locks:
            for line in locks:
                fields = line.split()
                if len(fields) < 6 or fields[1] != "FLOCK" or fields[4] == "-1":
                    continue
                major, minor, number = fields[5].split(":")
                if (
                    int(major, 16) == os.major(inode.st_dev)
                    and int(minor, 16) == os.minor(inode.st_dev)
                    and int(number) == inode.st_ino
                ):
                    return fields[4]
    except (OSError, ValueError):
        pass
    return None


@contextmanager
def net_helper_lock() -> Iterator[None]:
    """Create an independent lock for each host network critical section."""
    from config import config

    lock = FileLock(
        config.net_helper_lock_path,
        timeout=config.net_helper_lock_timeout,
        fallback_to_soft=False,
    )
    try:
        acquired = lock.acquire()
    except FileLockTimeout as error:
        owner = _net_helper_lock_owner(config.net_helper_lock_path)
        if owner is not None:
            error.add_note(f"Network helper lock owner at timeout: PID {owner}")
        else:
            error.add_note("Network helper lock owner at timeout: unavailable")
        raise
    with acquired:
        yield


def _run_network_command(args, **kwargs):
    """Bound commands run while holding the shared namespace helper lock."""
    try:
        return subprocess.run(args, timeout=NETWORK_COMMAND_TIMEOUT, **kwargs)
    except subprocess.TimeoutExpired as e:
        raise TimeoutError(
            f"Network helper command timed out after {e.timeout}s: {shlex.join(args)}"
        ) from e


def can_create_namespaces(namespace="vpp_chk_4212"):
    """Check if the environment allows creating the namespaces"""
    with net_helper_lock():
        try:
            result = _run_network_command(
                ["ip", "netns", "add", namespace], capture_output=True
            )
            if result.returncode != 0:
                return False
            _run_network_command(["ip", "netns", "del", namespace], capture_output=True)
            return True
        except FileNotFoundError:
            return False


def _record_network_fixture(
    history_file: str, names: list[str], delete_args: list[str]
) -> None:
    """Record names in a history file for the teardown to delete them

    If the record cannot be written, delete the fixture with delete_args
    and raise, so that nothing the teardown does not know about is left.
    """
    try:
        with open(history_file, "a") as history:
            history.write("".join(f"{name}\n" for name in names))
    except OSError:
        _run_network_command(delete_args, capture_output=True)
        raise


def create_namespace(history_file, ns=None, prefix="vpp_ns"):
    """Create one or more namespaces."""

    with net_helper_lock():
        namespaces = []
        retries = 5

        if ns is None:
            result = None

            for retry in range(retries):
                new_namespace_name = f"{prefix}{network_fixture_suffix()}"
                # Check if the namespace already exists
                result = _run_network_command(
                    ["ip", "netns", "add", new_namespace_name],
                    capture_output=True,
                    text=True,
                )
                if result.returncode == 0:
                    _record_network_fixture(
                        history_file,
                        [new_namespace_name],
                        ["ip", "netns", "del", new_namespace_name],
                    )
                    return new_namespace_name
            error_message = result.stderr if result else "Unknown error"
            raise Exception(
                f"Failed to generate a unique namespace name after {retries} attempts."
                f"Error from last attempt: {error_message}"
            )
        elif isinstance(ns, str):
            namespaces = [ns]
        else:
            namespaces = ns

        for namespace in namespaces:
            for attempt in range(retries):
                result = _run_network_command(
                    ["ip", "netns", "add", namespace],
                    capture_output=True,
                    text=True,
                )

                if result.returncode == 0:
                    _record_network_fixture(
                        history_file, [namespace], ["ip", "netns", "del", namespace]
                    )
                    break
                if attempt >= retries - 1:
                    raise Exception(
                        f"Failed to create namespace {namespace} after {retries} attempts. Error: {result.stderr}"
                    )
        return ns


def _namespace_route(op, what, ns, prefix, gw_ip, dev, route_type, check, nh_id=None):
    with net_helper_lock():
        try:
            cmd = ["ip", "netns", "exec", ns, "ip", "route", op]
            if route_type is not None:
                cmd += [route_type]
            cmd += [prefix]
            if gw_ip is not None:
                cmd += ["via", gw_ip]
            if dev is not None:
                cmd += ["dev", dev]
            if nh_id is not None:
                cmd += ["nhid", str(nh_id)]
            _run_network_command(cmd, capture_output=True, check=check)
        except subprocess.CalledProcessError as e:
            raise Exception(f"Error {what} namespace: {e.stderr.decode()}") from e


def add_namespace_route(
    ns, prefix, gw_ip=None, dev=None, route_type=None, check=True, nh_id=None
):
    """Add a route to a namespace.
    arguments:
    ns -- namespace string value
    prefix -- NETWORK/MASK or "default"
    gw_ip -- Gateway IP
    dev -- Output Device
    route_type -- Route type (e.g. "blackhole", "unreachable", "prohibit")
    nh_id -- id of a nexthop object
    """
    _namespace_route(
        "add", "adding route to", ns, prefix, gw_ip, dev, route_type, check, nh_id
    )


def delete_namespace_route(ns, prefix, gw_ip=None, dev=None, check=True):
    """Delete a route from a namespace.
    arguments:
    ns -- namespace string value
    prefix -- NETWORK/MASK or "default"
    gw_ip -- Gateway IP
    dev -- Output Device
    """
    _namespace_route("del", "deleting route from", ns, prefix, gw_ip, dev, None, check)


class NextHop:
    def __init__(self, gw_ip=None, dev=None):
        if gw_ip is None and dev is None:
            raise Exception("must specify either gw_ip or dev, or both")
        self.gw_ip = gw_ip
        self.dev = dev

    def args(self):
        r = ["nexthop"]
        if self.gw_ip is not None:
            r += ["via", self.gw_ip]
        if self.dev is not None:
            r += ["dev", self.dev]
        return r


def add_namespace_multipath_route(ns, prefix, *next_hops):
    """Add a multipath route to a namespace.
    arguments:
    ns -- namespace string value
    prefix -- NETWORK/MASK or "default"
    next_hops - a list of NextHop objects
    """
    with net_helper_lock():
        try:
            cmd = ["ip", "netns", "exec", ns, "ip", "route", "add", prefix]
            for next_hop in next_hops:
                cmd += next_hop.args()
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error adding route to namespace: {e.stderr.decode()}"
            ) from e


def add_namespace_nexthop(ns, nh_id, gw_ip=None, dev=None, group=None):
    """Add a nexthop object to a namespace.
    arguments:
    ns -- namespace string value
    nh_id -- id of the nexthop object
    gw_ip -- Gateway IP
    dev -- Output Device
    group -- ids of the nexthop objects that make a group
    """
    with net_helper_lock():
        try:
            cmd = ["ip", "netns", "exec", ns, "ip", "nexthop", "add", "id", str(nh_id)]
            if group is not None:
                cmd += ["group", "/".join(str(i) for i in group)]
            if gw_ip is not None:
                cmd += ["via", gw_ip]
            if dev is not None:
                cmd += ["dev", dev]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error adding nexthop to namespace: {e.stderr.decode()}"
            ) from e


def del_namespace_nexthop(ns, nh_id):
    """Delete a nexthop object from a namespace."""
    with net_helper_lock():
        try:
            cmd = ["ip", "netns", "exec", ns, "ip", "nexthop", "del", "id", str(nh_id)]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error deleting nexthop from namespace: {e.stderr.decode()}"
            ) from e


def del_namespace_route(ns, prefix, check=True):
    """Delete a route from a namespace."""
    with net_helper_lock():
        try:
            cmd = ["ip", "netns", "exec", ns, "ip", "route", "del", prefix]
            _run_network_command(cmd, capture_output=True, check=check)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error deleting route from namespace: {e.stderr.decode()}"
            ) from e


def add_namespace_address(ns, ifname, prefix):
    """Add an IP address to an interface in a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "addr",
                "add",
                prefix,
                "dev",
                ifname,
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error adding address {prefix} to {ifname} in namespace {ns}: "
                f"{e.stderr.decode()}"
            ) from e


def del_namespace_address(ns, ifname, prefix):
    """Delete an IP address from an interface in a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "addr",
                "del",
                prefix,
                "dev",
                ifname,
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error deleting address {prefix} from {ifname} in namespace {ns}: "
                f"{e.stderr.decode()}"
            ) from e


def add_namespace_neighbor(ns, ifname, ip_addr, mac_addr):
    """Add a static neighbor (ARP/NDP) entry in a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "neigh",
                "replace",
                ip_addr,
                "dev",
                ifname,
                "lladdr",
                mac_addr,
                "nud",
                "permanent",
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error adding neighbor {ip_addr} -> {mac_addr} on {ifname} "
                f"in namespace {ns}: {e.stderr.decode()}"
            ) from e


def del_namespace_neighbor(ns, ifname, ip_addr):
    """Delete a neighbor (ARP/NDP) entry from a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "neigh",
                "del",
                ip_addr,
                "dev",
                ifname,
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error deleting neighbor {ip_addr} on {ifname} "
                f"in namespace {ns}: {e.stderr.decode()}"
            ) from e


def add_namespace_vlan(ns, parent, ifname, vlan_id):
    """Add a VLAN link to a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "link",
                "add",
                "link",
                parent,
                "name",
                ifname,
                "type",
                "vlan",
                "id",
                str(vlan_id),
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error adding vlan {ifname} (id {vlan_id}) on {parent} "
                f"in namespace {ns}: {e.stderr.decode()}"
            ) from e


def add_namespace_qinq(ns, parent, ifname, vlan_id):
    """Add a QinQ (vlan-on-vlan) link to a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "link",
                "add",
                "link",
                parent,
                "name",
                ifname,
                "type",
                "vlan",
                "protocol",
                "802.1Q",
                "id",
                str(vlan_id),
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error adding qinq {ifname} (id {vlan_id}) on {parent} "
                f"in namespace {ns}: {e.stderr.decode()}"
            ) from e


def del_namespace_link(ns, ifname):
    """Delete a link from a namespace."""
    with net_helper_lock():
        try:
            cmd = [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "link",
                "del",
                ifname,
            ]
            _run_network_command(cmd, capture_output=True, check=True)
        except subprocess.CalledProcessError as e:
            raise Exception(
                f"Error deleting link {ifname} in namespace {ns}: "
                f"{e.stderr.decode()}"
            ) from e


def delete_all_host_interfaces(history_file):
    """Delete all host interfaces whose names have been added to the history file."""

    with net_helper_lock():
        if os.path.exists(history_file):
            with open(history_file, "r") as if_file:
                for line in if_file:
                    if_name = line.strip()
                    if if_name:
                        _delete_host_interfaces(if_name)
                os.remove(history_file)


def _delete_host_interfaces(*host_interface_names):
    """Delete host interfaces.
    arguments:
    host_interface_names - sequence of host interface names to be deleted
    """
    for host_interface_name in host_interface_names:
        retries = 3
        for attempt in range(retries):
            check_result = _run_network_command(
                ["ip", "link", "show", host_interface_name],
                capture_output=True,
                text=True,
            )
            if check_result.returncode != 0:
                break

            result = _run_network_command(
                ["ip", "link", "del", host_interface_name],
                capture_output=True,
                text=True,
            )

            if result.returncode == 0:
                break
            if attempt < retries - 1:
                time.sleep(1)
            else:
                raise Exception(
                    f"Failed to delete host interface {host_interface_name} after {retries} attempts"
                )


def create_host_interface(
    history_file, host_namespace, *host_ip_prefixes, vpp_if_name=None, host_if_name=None
):
    """Create a host interface of type veth.
    arguments:
    host_namespace -- host namespace into which the host_interface needs to be set
    host_ip_prefixes -- a sequence of ip/prefix-lengths to be set
                        on the host_interface
    vpp_if_name -- name of the veth interface on the VPP side
    host_if_name -- name of the veth interface on the host side
    """
    with net_helper_lock():
        retries = 5

        for attempt in range(retries):
            if_name = host_if_name or f"hostif{network_fixture_suffix()}"
            new_vpp_if_name = vpp_if_name or f"vppout{network_fixture_suffix()}"

            result = _run_network_command(
                [
                    "ip",
                    "link",
                    "add",
                    "name",
                    new_vpp_if_name,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    if_name,
                ],
                capture_output=True,
            )
            if result.returncode == 0:
                host_if_name = if_name
                vpp_if_name = new_vpp_if_name
                # deleting one end of a veth pair deletes the pair
                _record_network_fixture(
                    history_file,
                    [host_if_name, vpp_if_name],
                    ["ip", "link", "del", vpp_if_name],
                )
                break
            if attempt >= retries - 1:
                raise Exception(
                    f"Failed to create host interface {if_name} and vpp {new_vpp_if_name} after {retries} attempts. Error: {result.stderr.decode()}"
                )

        result = _run_network_command(
            ["ip", "link", "set", host_if_name, "netns", host_namespace],
            capture_output=True,
        )
        if result.returncode != 0:
            raise Exception(
                f"Error setting host interface namespace: {result.stderr.decode()}"
            )

        result = _run_network_command(
            ["ip", "link", "set", "dev", vpp_if_name, "up"], capture_output=True
        )
        if result.returncode != 0:
            raise Exception(
                f"Error bringing up the host interface: {result.stderr.decode()}"
            )

        result = _run_network_command(
            [
                "ip",
                "netns",
                "exec",
                host_namespace,
                "ip",
                "link",
                "set",
                "dev",
                host_if_name,
                "up",
            ],
            capture_output=True,
        )
        if result.returncode != 0:
            raise Exception(
                f"Error bringing up the host interface in namespace: {result.stderr.decode()}"
            )

        for host_ip_prefix in host_ip_prefixes:
            # Duplicate address detection is not what the tests check, it
            # would only delay the use of the IPv6 addresses.
            flags = ["nodad"] if ":" in host_ip_prefix else []
            result = _run_network_command(
                [
                    "ip",
                    "netns",
                    "exec",
                    host_namespace,
                    "ip",
                    "addr",
                    "add",
                    host_ip_prefix,
                    "dev",
                    host_if_name,
                    *flags,
                ],
                capture_output=True,
            )
            if result.returncode != 0:
                raise Exception(
                    f"Error setting ip prefix on the host interface: {result.stderr.decode()}"
                )

        return host_if_name, vpp_if_name


def set_interface_mtu(namespace, interface, mtu, logger):
    """Set an MTU number on a linux device interface."""
    args = ["ip", "link", "set", "mtu", str(mtu), "dev", interface]
    if namespace:
        args = ["ip", "netns", "exec", namespace] + args
    with net_helper_lock():
        retries = 3
        for attempt in range(retries):
            result = _run_network_command(args, capture_output=True)
            if result.returncode == 0:
                break
            if attempt < retries - 1:
                time.sleep(1)
            else:
                raise Exception(
                    f"Failed to set MTU on interface {interface} in namespace {namespace} after {retries} attempts"
                )


def set_interface_up(namespace, interface):
    """Set interface state to up."""
    args = ["ip", "link", "set", "up", "dev", interface]
    if namespace:
        args = ["ip", "netns", "exec", namespace] + args
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True)
        if result.returncode != 0:
            raise Exception(f"Failed to set interface {interface} up state.")


def set_interface_down(namespace, interface):
    """Set interface state to down."""
    args = ["ip", "link", "set", "down", "dev", interface]
    if namespace:
        args = ["ip", "netns", "exec", namespace] + args
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True)
        if result.returncode != 0:
            raise Exception(f"Failed to set interface {interface} down state.")


def enable_interface_gso(namespace, interface):
    """Enable GSO offload on a linux device interface."""
    args = ["ethtool", "-K", interface, "rx", "on", "tx", "on"]
    if namespace:
        args = ["ip", "netns", "exec", namespace] + args
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True)
        if result.returncode != 0:
            raise Exception(
                f"Error enabling GSO offload on interface {interface} in namespace {namespace}: {result.stderr.decode()}"
            )


def disable_interface_gso(namespace, interface):
    """Disable GSO offload on a linux device interface."""
    args = ["ethtool", "-K", interface, "rx", "off", "tx", "off"]
    if namespace:
        args = ["ip", "netns", "exec", namespace] + args
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True)
        if result.returncode != 0:
            raise Exception(
                f"Error disabling GSO offload on interface {interface} in namespace {namespace}: {result.stderr.decode()}"
            )


def delete_all_namespaces(history_file):
    """Delete all namespaces whose names have been added to the history file."""
    with net_helper_lock():
        if os.path.exists(history_file):
            with open(history_file, "r") as ns_file:
                for line in ns_file:
                    ns_name = line.strip()
                    if ns_name:
                        _delete_namespace(ns_name)
                os.remove(history_file)


def _delete_namespace(ns):
    """Delete one or more namespaces.

    arguments:
    ns -- a list of namespace names or namespace
    """
    if isinstance(ns, str):
        namespaces = [ns]
    else:
        namespaces = ns

    existing_namespaces = _run_network_command(
        ["ip", "netns", "list"], capture_output=True, text=True
    ).stdout.splitlines()
    existing_namespaces = {line.split()[0] for line in existing_namespaces}

    for namespace in namespaces:
        if namespace not in existing_namespaces:
            continue

        retries = 3
        for attempt in range(retries):
            result = _run_network_command(
                ["ip", "netns", "del", namespace], capture_output=True
            )
            if result.returncode == 0:
                break
            if attempt < retries - 1:
                time.sleep(1)
            else:
                raise Exception(
                    f"Failed to delete namespace {namespace} after {retries} attempts"
                )


def list_namespace(ns):
    """List the IP address of a namespace."""
    with net_helper_lock():
        result = _run_network_command(
            ["ip", "netns", "exec", ns, "ip", "addr"], capture_output=True
        )
        if result.returncode != 0:
            raise Exception(
                f"Error listing IP addresses in namespace {ns}: {result.stderr.decode()}"
            )


def interface_exists(ns, ifname):
    """Check if an interface exists in a namespace."""
    args = ["ip", "netns", "exec", ns, "ip", "link", "show", "dev", ifname]
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True)
        return result.returncode == 0


def get_interface_info(ns, ifname):
    """Get interface link info as a dict from 'ip -j link show' output."""
    args = ["ip", "netns", "exec", ns, "ip", "-j", "link", "show", "dev", ifname]
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True, text=True)
        if result.returncode != 0:
            raise Exception(
                f"Error getting interface info for {ifname} in namespace {ns}: "
                f"{result.stderr}"
            )
    data = json.loads(result.stdout)
    if not data:
        raise Exception(f"No data returned for interface {ifname} in namespace {ns}")
    return data[0]


def get_interface_addresses(ns, ifname, family=None):
    """Get interface addresses as a list of (addr, prefix_len) tuples.

    family can be "inet" (IPv4) or "inet6" (IPv6) to filter, or None for all.
    """
    args = ["ip", "netns", "exec", ns, "ip", "-j", "addr", "show", "dev", ifname]
    with net_helper_lock():
        result = _run_network_command(args, capture_output=True, text=True)
        if result.returncode != 0:
            raise Exception(
                f"Error getting addresses for {ifname} in namespace {ns}: "
                f"{result.stderr}"
            )
    data = json.loads(result.stdout)
    addresses = []
    for iface in data:
        for addr_info in iface.get("addr_info", []):
            if family and addr_info.get("family") != family:
                continue
            addresses.append((addr_info["local"], addr_info["prefixlen"]))
    return addresses


def wait_for_ipv6_address(namespace: str, address: str, deadline: float) -> bool:
    """Return early on a usable IPv6 address, otherwise wait until the deadline."""
    args = ["ip", "-n", namespace, "-j", "-6", "addr", "show", "to", f"{address}/128"]
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            interfaces = json.loads(
                subprocess.check_output(
                    args, stderr=subprocess.DEVNULL, timeout=remaining
                )
            )
            if any(
                info.get("local") == address
                and not info.get("tentative")
                and not info.get("dadfailed")
                for interface in interfaces
                for info in interface.get("addr_info", ())
            ):
                return True
        except (
            OSError,
            subprocess.SubprocessError,
            ValueError,
            TypeError,
            AttributeError,
        ):
            break
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))
    time.sleep(max(0, deadline - time.monotonic()))
    return False


def is_interface_up(ns, ifname):
    """Check if interface has UP flag set in a namespace."""
    info = get_interface_info(ns, ifname)
    return "UP" in info.get("flags", [])


def get_interface_mtu(ns, ifname):
    """Get interface MTU as an integer from a namespace."""
    info = get_interface_info(ns, ifname)
    return info["mtu"]


def libmemif_test_app(memif_sock_path, logger):
    """Build & run the libmemif test_app for memif interface testing."""
    test_dir = os.path.dirname(os.path.realpath(__file__))
    ws_root = os.path.dirname(test_dir)
    libmemif_app = os.path.join(
        ws_root, "extras", "libmemif", "build", "examples", "test_app"
    )

    def build_libmemif_app():
        if not os.path.exists(libmemif_app):
            logger.info(f"Building app:{libmemif_app} for memif interface testing")
            libmemif_app_dir = os.path.join(ws_root, "extras", "libmemif", "build")
            os.makedirs(libmemif_app_dir, exist_ok=True)
            os.chdir(libmemif_app_dir)
            subprocess.run(["cmake", ".."], check=True)
            subprocess.run(["make", "test_app"], check=True)

    def start_libmemif_app():
        """Restart once if the initial run fails."""
        max_tries = 2
        run = 0
        while run < max_tries:
            result = subprocess.run(
                [libmemif_app, "-b", "9216", "-s", memif_sock_path], capture_output=True
            )
            if result.returncode == 0:
                break
            logger.error(
                f"Restarting libmemif app due to error: {result.stderr.decode()}"
            )
            run += 1
            time.sleep(1)

    build_libmemif_app()
    process = Process(target=start_libmemif_app)
    process.start()
    return process
