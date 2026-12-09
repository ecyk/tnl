from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass

import libvirt
from mcp.server import MCPServer

from tnl.common import TnlError, guest, ok

logger = logging.getLogger("tnl")

PORT = 18702

mcp = MCPServer(
    "tnl-linux",
    instructions=(
        "tnl-linux configures and tests Linux VMs inside labs built by tnl-lab: addresses, routing, "
        "NAT, bridging, and reachability checks.\n"
        "- A VM is usable only after tnl-lab wait_for_agent succeeds. Its result (and get_lab_status) "
        "says which guest interface is on which lab network.\n"
        "- There is no shell: only these typed tools. Changes are runtime only and lost on reboot.\n"
        "- For internet access, a router needs a NIC on tnl-lab's 'default' network, IP forwarding and "
        "masquerade on that NIC; other VMs route through it.\n"
        "Workflow: set addresses, then forwarding and routes, then verify with ping."
    ),
)


@dataclass(frozen=True)
class PingResult:
    reachable: bool
    output: str


@dataclass(frozen=True)
class ServiceStatus:
    active: bool
    state: str
    output: str


# Linux interface names: at most 15 bytes (IFNAMSIZ - 1), no '/', whitespace or ':' and never starting with '-'.
IFACE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
# Hostname: letters, digits, '.' and '-' (no leading '-'), at most 64 chars like systemd's static hostname.
HOSTNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}")


@dataclass(frozen=True)
class ForwardingState:
    ipv4: bool | None
    ipv6: bool | None


def _iface(interface: str) -> str:
    if not IFACE_RE.fullmatch(interface):
        raise TnlError(f"Invalid interface name {interface!r}.")
    return interface


def _cidr(cidr: str) -> ipaddress.IPv4Interface | ipaddress.IPv6Interface:
    try:
        return ipaddress.ip_interface(cidr)
    except ValueError as exc:
        raise TnlError(f"Invalid CIDR {cidr!r}: {exc}") from exc


def _route_args(
    destination: str, gateway: str | None, interface: str | None
) -> tuple[str, list[str]]:
    gw = None
    if gateway is not None:
        try:
            gw = ipaddress.ip_address(gateway)
        except ValueError as exc:
            raise TnlError(f"Invalid gateway {gateway!r}: {exc}") from exc
    if destination == "default":
        # GUESS: without a gateway to tell the family, 'default' means the IPv4 default route.
        version = gw.version if gw is not None else 4
        dest = "default"
    else:
        try:
            net = ipaddress.ip_network(destination)
        except ValueError as exc:
            raise TnlError(
                f"Invalid destination {destination!r} (use 'default' or a network such as '10.20.0.0/24'): {exc}"
            ) from exc
        version, dest = net.version, str(net)
    if gw is not None and gw.version != version:
        raise TnlError(
            f"Gateway {gateway!r} is not the same IP version as destination {destination!r}."
        )
    argv = [dest]
    if gw is not None:
        argv += ["via", str(gw)]
    if interface is not None:
        argv += ["dev", _iface(interface)]
    return f"-{version}", argv


@mcp.tool()
def get_interfaces(lab: str, vm: str) -> str:
    """List interfaces and their IP addresses."""
    return ok(guest(lab, vm)("ip", ["-br", "addr"]), "get_interfaces")


@mcp.tool()
def get_routes(lab: str, vm: str) -> str:
    """Show the routing table."""
    return ok(guest(lab, vm)("ip", ["route"]), "get_routes")


@mcp.tool()
def get_neighbors(lab: str, vm: str) -> str:
    """Show the ARP/NDP neighbor table."""
    return ok(guest(lab, vm)("ip", ["neigh", "show"]), "get_neighbors")


@mcp.tool()
def set_link(lab: str, vm: str, interface: str, up: bool) -> str:
    """Bring an interface up or down (e.g. to simulate a link failure)."""
    state = "up" if up else "down"
    ok(
        guest(lab, vm)("ip", ["link", "set", "dev", _iface(interface), state]),
        "set_link",
    )
    return f"{interface}: {state}"


@mcp.tool()
def set_hostname(lab: str, vm: str, hostname: str) -> str:
    """Set the hostname (letters, digits, '.' and '-')."""
    if not HOSTNAME_RE.fullmatch(hostname):
        raise TnlError(
            f"Invalid hostname {hostname!r}: use letters, digits, '.' and '-' (max 64)."
        )
    ok(guest(lab, vm)("hostnamectl", ["set-hostname", "--", hostname]), "set_hostname")
    return hostname


@mcp.tool()
def set_ip(lab: str, vm: str, interface: str, cidr: str) -> str:
    """Add an IP to an interface and bring it up. Existing IPs are kept.

    Args:
        cidr: Address with prefix, e.g. '10.0.1.1/24'.
    """
    addr = str(_cidr(cidr))
    run = guest(lab, vm)
    ok(run("ip", ["addr", "replace", addr, "dev", _iface(interface)]), "set_ip")
    ok(run("ip", ["link", "set", interface, "up"]), "link_up")
    return f"{interface}: {addr}"


@mcp.tool()
def remove_ip(lab: str, vm: str, interface: str, cidr: str) -> str:
    """Remove an IP from an interface.

    Args:
        cidr: Address with prefix, e.g. '10.0.1.1/24'.
    """
    addr = str(_cidr(cidr))
    ok(
        guest(lab, vm)("ip", ["addr", "del", addr, "dev", _iface(interface)]),
        "remove_ip",
    )
    return f"{interface}: removed {addr}"


@mcp.tool()
def add_route(
    lab: str,
    vm: str,
    destination: str,
    gateway: str | None = None,
    interface: str | None = None,
    metric: int | None = None,
) -> str:
    """Add or replace a route. Give a gateway, an interface, or both.

    Args:
        destination: 'default' or a network, e.g. '10.0.2.0/24'.
        gateway: Next-hop IP.
        interface: Outgoing interface, e.g. 'eth1'.
    """
    if gateway is None and interface is None:
        raise TnlError("add_route needs a gateway, an interface, or both.")
    family, argv = _route_args(destination, gateway, interface)
    MAX_METRIC = 2**32 - 1

    if metric is not None:
        if not 0 <= metric <= MAX_METRIC:
            raise TnlError(f"Metric must be between 0 and {MAX_METRIC}.")
        argv += ["metric", str(metric)]
    # 'replace' so re-running the same call succeeds instead of failing with "File exists".
    ok(guest(lab, vm)("ip", [family, "route", "replace", *argv]), "add_route")
    return " ".join(argv)


@mcp.tool()
def delete_route(
    lab: str,
    vm: str,
    destination: str,
    gateway: str | None = None,
    interface: str | None = None,
) -> str:
    """Delete a route.

    Args:
        destination: 'default' or a network, e.g. '10.0.2.0/24'.
        gateway: Optional, to pick which route to delete.
        interface: Optional, to pick which route to delete.
    """
    family, argv = _route_args(destination, gateway, interface)
    ok(guest(lab, vm)("ip", [family, "route", "del", *argv]), "delete_route")
    return " ".join(argv)


@mcp.tool()
def set_ip_forwarding(
    lab: str, vm: str, enabled: bool, family: str = "ipv4"
) -> ForwardingState:
    """Turn IP forwarding on or off (makes the VM a router). Lost on reboot.

    Args:
        family: 'ipv4', 'ipv6' or 'both'.
    """
    FORWARD_KEYS = {
        "ipv4": "net.ipv4.ip_forward",
        "ipv6": "net.ipv6.conf.all.forwarding",
    }
    if family == "both":
        families = ["ipv4", "ipv6"]
    elif family in FORWARD_KEYS:
        families = [family]
    else:
        raise TnlError(f"Invalid family {family!r}: use 'ipv4', 'ipv6' or 'both'.")
    run = guest(lab, vm)
    for fam in families:
        ok(
            run("sysctl", ["-w", f"{FORWARD_KEYS[fam]}={int(enabled)}"]),
            "set_ip_forwarding",
        )

    def read(key: str) -> bool | None:
        res = run("sysctl", ["-n", key])
        return res.stdout.strip() == "1" if res.exit_code == 0 else None

    return ForwardingState(
        ipv4=read(FORWARD_KEYS["ipv4"]), ipv6=read(FORWARD_KEYS["ipv6"])
    )


@mcp.tool()
def set_masquerade(lab: str, vm: str, interface: str, enabled: bool) -> str:
    """Turn IPv4 NAT (masquerade) on or off for traffic leaving an interface (nftables).

    Use on a router's uplink so hosts behind it reach the internet. Also needs
    set_ip_forwarding. Lost on reboot.
    """
    elem = f'add element ip tnl masq {{ "{_iface(interface)}" }}'
    script = [
        "add table ip tnl",
        "add chain ip tnl postrouting { type nat hook postrouting priority 100 ; }",
        "add set ip tnl masq { type ifname ; }",
        "flush chain ip tnl postrouting",
        "add rule ip tnl postrouting oifname @masq masquerade",
        elem,  # add then delete in one transaction, so turning it off never fails
    ]
    if not enabled:
        script.append(elem.replace("add", "delete", 1))
    ok(guest(lab, vm)("nft", [" ; ".join(script)]), "set_masquerade")
    return f"{interface}: masquerade {'on' if enabled else 'off'}"


@mcp.tool()
def set_bridge(lab: str, vm: str, bridge: str, interfaces: list[str]) -> str:
    """Make the VM an L2 switch: add the interfaces to a Linux bridge and bring all up.

    Creates the bridge if needed. Ports already on it stay. Lost on reboot.
    """
    run = guest(lab, vm)
    br = _iface(bridge)
    ports = [_iface(i) for i in interfaces]
    if run("ip", ["link", "show", "dev", br]).exit_code != 0:
        ok(run("ip", ["link", "add", "name", br, "type", "bridge"]), "set_bridge")
    for port in ports:
        ok(run("ip", ["link", "set", "dev", port, "master", br, "up"]), "set_bridge")
    ok(run("ip", ["link", "set", "dev", br, "up"]), "set_bridge")
    return f"{br}: {', '.join(ports) or 'no ports'}"


@mcp.tool()
def delete_bridge(lab: str, vm: str, bridge: str) -> str:
    """Delete a Linux bridge. Its ports are released, not deleted."""
    ok(
        guest(lab, vm)("ip", ["link", "del", "dev", _iface(bridge), "type", "bridge"]),
        "delete_bridge",
    )
    return f"{bridge}: deleted"


@mcp.tool()
def ping(
    lab: str,
    vm: str,
    target: str,
    count: int = 3,
    source: str | None = None,
    timeout_sec: int = 2,
) -> PingResult:
    """Ping a target from the VM.

    Args:
        count: Pings to send (1-10).
        source: Interface (e.g. 'eth1') or source IP to send from.
        timeout_sec: Seconds to wait for each reply (1-10).
    """
    if not 1 <= count <= 10 or not 1 <= timeout_sec <= 10:
        raise TnlError("count and timeout_sec must each be between 1 and 10.")
    argv = ["-n", "-c", str(count), "-W", str(timeout_sec)]
    if source is not None:
        try:
            argv += ["-I", str(ipaddress.ip_address(source))]
        except ValueError:
            argv += ["-I", _iface(source)]
    res = guest(lab, vm)("ping", [*argv, "--", target])
    return PingResult(
        reachable=res.exit_code == 0, output=(res.stdout + res.stderr).strip()
    )


@mcp.tool()
def check_service(lab: str, vm: str, service: str) -> ServiceStatus:
    """Check whether a systemd service is running."""
    run = guest(lab, vm)
    state = run("systemctl", ["is-active", "--", service]).stdout.strip() or "unknown"
    status = run("systemctl", ["status", "--no-pager", "-n", "15", "--", service])
    return ServiceStatus(
        active=state == "active",
        state=state,
        output=(status.stdout or status.stderr).strip(),
    )


def main() -> None:
    libvirt.registerErrorHandler(
        lambda _ctx, err: logger.debug("libvirt: %s", err), None
    )
    mcp.run(transport="streamable-http", host="127.0.0.1", port=PORT)
