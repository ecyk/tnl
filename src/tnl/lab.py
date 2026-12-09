from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import time
import xml.etree.ElementTree as ET
from collections.abc import Generator
from dataclasses import dataclass

import libvirt
import libvirt_qemu
from mcp.server import MCPServer

from tnl.common import (
    PREFIX,
    TnlError,
    connect,
    domain,
    find,
    libvirt_name,
    logger,
    parse_name,
    validate_name,
)

PORT = 18701
# One libvirt storage pool holds the golden images and the lab overlay disks.
POOL = "default"
IMAGE_PATTERNS = ("*.qcow2",)
MAX_AGENT_WAIT_SEC = 600

_DOMAIN_STATES = {
    libvirt.VIR_DOMAIN_RUNNING: "running",
    libvirt.VIR_DOMAIN_BLOCKED: "blocked",
    libvirt.VIR_DOMAIN_PAUSED: "paused",
    libvirt.VIR_DOMAIN_SHUTDOWN: "shutdown",
    libvirt.VIR_DOMAIN_SHUTOFF: "shutoff",
    libvirt.VIR_DOMAIN_CRASHED: "crashed",
}

mcp = MCPServer(
    "tnl-lab",
    instructions=(
        "tnl builds small, isolated virtual network labs on one KVM host, so you can design a network, "
        "configure it and prove it works. tnl-lab owns the lab itself: VMs cloned from golden images and "
        "the L2 networks between them. A separate server per guest OS (tnl-linux for Linux) configures "
        "and tests what runs inside the VMs.\n"
        "Workflow: networks, then VMs, then wait_for_agent on each VM, then configure and test with the "
        "OS server, then destroy_lab.\n"
        "- Each lab network is one isolated L2 segment (a virtual switch). The network 'default' is "
        "libvirt's NAT network and gives a VM internet access.\n"
        "- Name VMs after their OS and role (e.g. linux-r1); tnl does not record a VM's OS.\n"
        "- destroy_lab removes everything in the lab: VMs, networks and disks."
    ),
)


@dataclass(frozen=True)
class BaseImage:
    name: str
    size: str
    used: str


@dataclass(frozen=True)
class ImageList:
    images: list[BaseImage]


@dataclass(frozen=True)
class LabList:
    labs: list[str]


@dataclass(frozen=True)
class NicInfo:
    network: str
    mac: str
    guest_interface: str | None


@dataclass(frozen=True)
class VmInfo:
    lab: str
    name: str
    networks: tuple[str, ...]
    interfaces: tuple[NicInfo, ...]


@dataclass(frozen=True)
class VmStatus:
    name: str
    state: str
    vcpus: int
    ram_mb: int
    addresses: dict[str, list[str]]
    interfaces: tuple[NicInfo, ...]


@dataclass(frozen=True)
class LabStatus:
    lab: str
    vms: tuple[VmStatus, ...]
    networks: tuple[str, ...]


@dataclass(frozen=True)
class AgentReady:
    vm: str
    waited_sec: float
    interfaces: tuple[NicInfo, ...]


@dataclass(frozen=True)
class DestroyResult:
    lab: str
    removed: tuple[str, ...]
    errors: tuple[str, ...]


def _gib(n: int) -> str:
    return f"{n / 2**30:.1f} GiB"


def _pool(conn: libvirt.virConnect) -> libvirt.virStoragePool:
    pool = find(conn.storagePoolLookupByName, POOL, libvirt.VIR_ERR_NO_STORAGE_POOL)
    if pool is None:
        raise TnlError(f"Storage pool {POOL!r} does not exist.")
    if not pool.isActive():
        pool.create()
    pool.refresh()
    return pool


def _domain_xmls(conn: libvirt.virConnect) -> Generator[ET.Element, None, None]:
    for dom in conn.listAllDomains():
        try:
            yield ET.fromstring(dom.XMLDesc(libvirt.VIR_DOMAIN_XML_INACTIVE))
        except libvirt.libvirtError as exc:
            logger.debug("Skipping domain while scanning XML: %s", exc)


def _volumes_in_use(conn: libvirt.virConnect) -> set[str]:
    used: set[str] = set()
    for root in _domain_xmls(conn):
        for src in root.findall("./devices/disk/source"):
            for attr in ("file", "dev"):
                if src.get(attr):
                    used.add(os.path.realpath(src.get(attr)))
            if src.get("pool") and src.get("volume"):
                used.add(f"{src.get('pool')}/{src.get('volume')}")
    return used


def _vol_in_use(vol: libvirt.virStorageVol, used: set[str]) -> bool:
    return os.path.realpath(vol.path()) in used or f"{POOL}/{vol.name()}" in used


def _is_allowed_image_name(name: str) -> bool:
    if name.startswith(f"{PREFIX}_") or not name.endswith(".qcow2"):
        return False
    return any(fnmatch.fnmatchcase(name, pat) for pat in IMAGE_PATTERNS)


def _resolve_base_image(conn: libvirt.virConnect, image: str) -> libvirt.virStorageVol:
    image_name = image if image.endswith(".qcow2") else f"{image}.qcow2"
    if "/" in image_name or not _is_allowed_image_name(image_name):
        raise TnlError(
            f"Image {image!r} is not an allowed base image. Use list_base_images()."
        )
    base = find(
        _pool(conn).storageVolLookupByName, image_name, libvirt.VIR_ERR_NO_STORAGE_VOL
    )
    if base is None:
        raise TnlError(f"Base image {image!r} not found. Use list_base_images().")
    if _vol_in_use(base, _volumes_in_use(conn)):
        raise TnlError(
            f"Image {image!r} is attached to a VM as a writable disk and cannot be a base image."
        )
    return base


def _lab_names(conn: libvirt.virConnect) -> set[str]:
    names = [d.name() for d in conn.listAllDomains()]
    names += [n.name() for n in conn.listAllNetworks()]
    return {p[0] for n in names if (p := parse_name(n))}


def _undefine_domain(dom: libvirt.virDomain) -> None:
    if dom.isActive():
        dom.destroy()
    dom.undefineFlags(
        libvirt.VIR_DOMAIN_UNDEFINE_MANAGED_SAVE
        | libvirt.VIR_DOMAIN_UNDEFINE_SNAPSHOTS_METADATA
        | libvirt.VIR_DOMAIN_UNDEFINE_NVRAM
    )


def _agent_interfaces(dom: libvirt.virDomain) -> dict | None:
    if not dom.isActive():
        return None
    try:
        return dom.interfaceAddresses(libvirt.VIR_DOMAIN_INTERFACE_ADDRESSES_SRC_AGENT)
    except libvirt.libvirtError:
        return None


def _addrs(ifaces: dict) -> dict[str, list[str]]:
    return {
        name: [a["addr"] for a in info["addrs"]]
        for name, info in ifaces.items()
        if name != "lo" and info.get("addrs")
    }


def _domain_addresses(
    dom: libvirt.virDomain, agent_ifaces: dict | None
) -> dict[str, list[str]]:
    if not dom.isActive():
        return {}
    if result := _addrs(agent_ifaces or {}):
        return result
    try:
        return _addrs(
            dom.interfaceAddresses(libvirt.VIR_DOMAIN_INTERFACE_ADDRESSES_SRC_LEASE)
        )
    except libvirt.libvirtError:
        return {}


def _nic_mac(vm_full_name: str, network: str, attempt: int = 0) -> str:
    digest = hashlib.sha256(f"{vm_full_name}|{network}|{attempt}".encode()).digest()
    return "52:54:00:" + ":".join(f"{b:02x}" for b in digest[:3])


def _assign_macs(
    conn: libvirt.virConnect, vm_full_name: str, targets: list[str]
) -> list[str]:
    used = {
        mac.get("address").lower()
        for root in _domain_xmls(conn)
        for mac in root.findall("./devices/interface/mac")
        if mac.get("address")
    }
    macs = []
    for target in targets:
        for attempt in range(16):
            mac = _nic_mac(vm_full_name, target, attempt)
            if mac not in used:
                break
        else:
            raise TnlError(f"Could not pick a free MAC for {vm_full_name} on {target}.")
        used.add(mac)
        macs.append(mac)
    return macs


def _nic_infos(
    dom: libvirt.virDomain, agent_ifaces: dict | None
) -> tuple[NicInfo, ...]:
    by_mac = {
        (info.get("hwaddr") or "").lower(): name
        for name, info in (agent_ifaces or {}).items()
        if info.get("hwaddr")
    }
    nics = []
    root = ET.fromstring(dom.XMLDesc(libvirt.VIR_DOMAIN_XML_INACTIVE))
    for iface in root.findall("./devices/interface"):
        src, mac_el = iface.find("source"), iface.find("mac")
        if src is None or mac_el is None or not src.get("network"):
            continue
        net, mac = src.get("network"), mac_el.get("address", "").lower()
        parsed = parse_name(
            net
        )  # lab-facing name: 'default' or the short name of a tnl network
        nics.append(
            NicInfo(
                network=parsed[1] if parsed else net,
                mac=mac,
                guest_interface=by_mac.get(mac),
            )
        )
    return tuple(nics)


def _build_network_xml(name: str) -> str:
    # Bridge names are at most 15 chars: '<prefix>-' plus a hash of the network name.
    bridge = (
        f"{PREFIX}-" + hashlib.sha256(name.encode()).hexdigest()[: 14 - len(PREFIX)]
    )
    net = ET.Element("network")
    ET.SubElement(net, "name").text = name
    ET.SubElement(net, "bridge", name=bridge, stp="off", delay="0")
    return ET.tostring(net, encoding="unicode")


def _build_overlay_xml(name: str, capacity: int, backing_path: str) -> str:
    vol = ET.Element("volume", type="file")
    ET.SubElement(vol, "name").text = name
    ET.SubElement(vol, "capacity", unit="bytes").text = str(capacity)
    ET.SubElement(vol, "allocation", unit="bytes").text = "0"
    ET.SubElement(ET.SubElement(vol, "target"), "format", type="qcow2")
    backing = ET.SubElement(vol, "backingStore")
    ET.SubElement(backing, "path").text = backing_path
    ET.SubElement(backing, "format", type="qcow2")
    return ET.tostring(vol, encoding="unicode")


def _build_domain_xml(
    name: str,
    disk_path: str,
    nics: list[tuple[str, str]],
    ram_mb: int,
    vcpus: int,
    uefi: bool,
    graphics: bool,
) -> str:
    domain_el = ET.Element("domain", type="kvm")
    ET.SubElement(domain_el, "name").text = name
    ET.SubElement(domain_el, "memory", unit="MiB").text = str(ram_mb)
    ET.SubElement(domain_el, "vcpu").text = str(vcpus)

    os_el = (
        ET.SubElement(domain_el, "os", firmware="efi")
        if uefi
        else ET.SubElement(domain_el, "os")
    )
    ET.SubElement(os_el, "type", arch="x86_64", machine="q35").text = "hvm"
    if uefi:
        fw = ET.SubElement(os_el, "firmware")
        ET.SubElement(fw, "feature", enabled="no", name="secure-boot")
    ET.SubElement(os_el, "boot", dev="hd")

    features = ET.SubElement(domain_el, "features")
    ET.SubElement(features, "acpi")
    ET.SubElement(features, "apic")
    ET.SubElement(domain_el, "cpu", mode="host-passthrough")
    ET.SubElement(domain_el, "clock", offset="utc")

    devices = ET.SubElement(domain_el, "devices")
    disk = ET.SubElement(devices, "disk", type="file", device="disk")
    ET.SubElement(disk, "driver", name="qemu", type="qcow2", discard="unmap")
    ET.SubElement(disk, "source", file=disk_path)
    ET.SubElement(disk, "target", dev="vda", bus="virtio")

    for net, mac in nics:
        iface = ET.SubElement(devices, "interface", type="network")
        ET.SubElement(iface, "mac", address=mac)
        ET.SubElement(iface, "source", network=net)
        ET.SubElement(iface, "model", type="virtio")

    ET.SubElement(devices, "console", type="pty")
    channel = ET.SubElement(devices, "channel", type="unix")
    ET.SubElement(channel, "source", mode="bind")
    ET.SubElement(channel, "target", type="virtio", name="org.qemu.guest_agent.0")

    if graphics:
        gfx = ET.SubElement(devices, "graphics", type="spice", autoport="yes")
        ET.SubElement(gfx, "listen", type="address", address="127.0.0.1")
        ET.SubElement(ET.SubElement(devices, "video"), "model", type="virtio")

    rng = ET.SubElement(devices, "rng", model="virtio")
    ET.SubElement(rng, "backend", model="random").text = "/dev/urandom"
    return ET.tostring(domain_el, encoding="unicode")


@mcp.tool()
def list_base_images() -> ImageList:
    """List golden images that VMs can be created from."""
    with connect() as conn:
        used = _volumes_in_use(conn)
        images = []
        for vol in _pool(conn).listAllVolumes():
            if not _is_allowed_image_name(vol.name()) or _vol_in_use(vol, used):
                continue
            _type, capacity, allocation = vol.info()
            images.append(
                BaseImage(name=vol.name(), size=_gib(capacity), used=_gib(allocation))
            )
    return ImageList(sorted(images, key=lambda i: i.name))


@mcp.tool()
def list_labs() -> LabList:
    """List existing labs."""
    with connect() as conn:
        return LabList(sorted(_lab_names(conn)))


@mcp.tool()
def create_network(lab: str, name: str) -> str:
    """Create an isolated L2 network (a virtual switch) in a lab."""
    if name == "default":
        raise TnlError("Network name 'default' is reserved for libvirt's NAT network.")
    full_name = libvirt_name(lab, name, "network")

    with connect() as conn:
        net = find(conn.networkLookupByName, full_name, libvirt.VIR_ERR_NO_NETWORK)
        if net is None:
            net = conn.networkDefineXML(_build_network_xml(full_name))
            try:
                net.create()
            except BaseException:
                net.undefine()
                raise
        elif not net.isActive():
            net.create()
    return name


@mcp.tool()
def create_vm(
    lab: str,
    name: str,
    image: str,
    networks: list[str],
    ram_mb: int = 1024,
    vcpus: int = 1,
    uefi: bool = False,
    graphics: bool = False,
) -> VmInfo:
    """Create and start a VM as a copy-on-write clone of a base image.

    Args:
        image: Name from list_base_images ('.qcow2' optional).
        networks: Lab networks to attach, one NIC each, in order. 'default' is
            libvirt's NAT network, for internet access.
        uefi: Needed for UEFI-only images (e.g. Debian cloud images).
        graphics: Add a SPICE display (for debugging).

    Guest interface names are usually unknown yet; wait_for_agent fills them in.
    """
    full_name = libvirt_name(lab, name, "vm")
    if not networks:
        raise TnlError("At least one network must be attached to the VM.")
    if len(set(networks)) != len(networks):
        raise TnlError(f"Duplicate network names in {networks!r}.")
    if ram_mb < 256 or vcpus < 1:
        raise TnlError("ram_mb must be at least 256 and vcpus at least 1.")

    with connect() as conn:
        # Validate everything before changing any state.
        if find(conn.lookupByName, full_name, libvirt.VIR_ERR_NO_DOMAIN) is not None:
            raise TnlError(f"VM {name!r} already exists in lab {lab!r}.")

        nets = []
        for net_name in networks:
            target = (
                "default"
                if net_name == "default"
                else libvirt_name(lab, net_name, "network")
            )
            net = find(conn.networkLookupByName, target, libvirt.VIR_ERR_NO_NETWORK)
            if net is None:
                raise TnlError(f"Network {net_name!r} not found. Create it first.")
            nets.append((target, net))

        base = _resolve_base_image(conn, image)
        pool = _pool(conn)
        targets = [t for t, _ in nets]
        nics = list(zip(targets, _assign_macs(conn, full_name, targets)))

        overlay_name = f"{full_name}.qcow2"
        if find(
            pool.storageVolLookupByName, overlay_name, libvirt.VIR_ERR_NO_STORAGE_VOL
        ):
            raise TnlError(
                f"Leftover volume {overlay_name!r} exists. Destroy the lab first."
            )

        # Provision, rolling back on any failure.
        for _target, net in nets:
            if not net.isActive():
                net.create()

        overlay = dom = None
        try:
            _type, capacity, _alloc = base.info()
            overlay = pool.createXML(
                _build_overlay_xml(overlay_name, capacity, base.path()), 0
            )
            dom = conn.defineXML(
                _build_domain_xml(
                    full_name, overlay.path(), nics, ram_mb, vcpus, uefi, graphics
                )
            )
            dom.create()
            # The guest has only just booted, so the agent rarely answers yet;
            # guest_interface stays None until wait_for_agent.
            interfaces = _nic_infos(dom, _agent_interfaces(dom))
        except BaseException:
            for cleanup in (
                lambda: dom and _undefine_domain(dom),
                lambda: overlay and overlay.delete(0),
            ):
                try:
                    cleanup()
                except libvirt.libvirtError as exc:
                    logger.warning("Rollback failed for %s: %s", full_name, exc)
            raise

    return VmInfo(lab=lab, name=name, networks=tuple(networks), interfaces=interfaces)


@mcp.tool()
def get_lab_status(lab: str) -> LabStatus:
    """Show a lab's VMs (state, IPs, which interface is on which network) and networks."""
    validate_name(lab, "lab")
    vms: list[VmStatus] = []
    networks: list[str] = []

    with connect() as conn:
        for dom in conn.listAllDomains():
            parsed = parse_name(dom.name())
            if not parsed or parsed[0] != lab:
                continue
            info = dom.info()
            agent_ifaces = _agent_interfaces(dom)
            vms.append(
                VmStatus(
                    name=parsed[1],
                    state=_DOMAIN_STATES.get(info[0], str(info[0])),
                    vcpus=info[3],
                    ram_mb=info[1] // 1024,
                    addresses=_domain_addresses(dom, agent_ifaces),
                    interfaces=_nic_infos(dom, agent_ifaces),
                )
            )
        for net in conn.listAllNetworks():
            parsed = parse_name(net.name())
            if parsed and parsed[0] == lab:
                networks.append(parsed[1])

    return LabStatus(
        lab=lab,
        vms=tuple(sorted(vms, key=lambda v: v.name)),
        networks=tuple(sorted(networks)),
    )


@mcp.tool()
def wait_for_agent(lab: str, vm: str, timeout_sec: float = 60.0) -> AgentReady:
    """Wait until the VM's guest agent answers (needed before any tnl-linux tool).

    Returns which guest interface is on which lab network.

    Args:
        timeout_sec: At most 600.
    """
    if not 0 < timeout_sec <= MAX_AGENT_WAIT_SEC:
        raise TnlError(
            f"timeout_sec must be more than 0 and at most {MAX_AGENT_WAIT_SEC}."
        )
    ping = json.dumps({"execute": "guest-ping"})
    start = time.monotonic()
    with connect() as conn:
        dom = domain(conn, lab, vm)
        while time.monotonic() - start < timeout_sec:
            if not dom.isActive():
                raise TnlError(f"VM {vm!r} is not running.")
            try:
                libvirt_qemu.qemuAgentCommand(dom, ping, 5, 0)
            except libvirt.libvirtError:
                time.sleep(1.0)
                continue
            waited = round(time.monotonic() - start, 2)
            return AgentReady(
                vm=vm,
                waited_sec=waited,
                interfaces=_nic_infos(dom, _agent_interfaces(dom)),
            )
    raise TnlError(f"Guest agent on {vm!r} did not respond within {timeout_sec}s.")


@mcp.tool()
def destroy_lab(lab: str) -> DestroyResult:
    """Delete a lab: all its VMs, networks and disks."""
    prefix = f"{PREFIX}_{validate_name(lab, 'lab')}_"
    removed: list[str] = []
    errors: list[str] = []

    def attempt(label: str, action) -> None:
        try:
            action()
            removed.append(label)
        except libvirt.libvirtError as exc:
            logger.warning("destroy_lab: %s: %s", label, exc)
            errors.append(f"{label}: {exc}")

    with connect() as conn:
        # Order matters: VMs first (they hold the disks and networks).
        for dom in conn.listAllDomains():
            if dom.name().startswith(prefix):
                attempt(f"vm {dom.name()}", lambda d=dom: _undefine_domain(d))
        for net in conn.listAllNetworks():
            if net.name().startswith(prefix):
                attempt(
                    f"network {net.name()}",
                    lambda n=net: (n.isActive() and n.destroy(), n.undefine()),
                )
        for vol in _pool(conn).listAllVolumes():
            if vol.name().startswith(prefix):
                attempt(f"volume {vol.name()}", lambda v=vol: v.delete(0))

    return DestroyResult(lab=lab, removed=tuple(removed), errors=tuple(errors))


def main() -> None:
    libvirt.registerErrorHandler(
        lambda _ctx, err: logger.debug("libvirt: %s", err), None
    )
    mcp.run(transport="streamable-http", host="127.0.0.1", port=PORT)
