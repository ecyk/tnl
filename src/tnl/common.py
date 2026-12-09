from __future__ import annotations

import base64
import json
import logging
import re
import time
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass

import libvirt
import libvirt_qemu
from mcp.server.mcpserver.exceptions import ToolError

logger = logging.getLogger("tnl")

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,23}")


class TnlError(ToolError):
    pass


URI = "qemu:///system"
PREFIX = "tnl"


def validate_name(value: str, kind: str) -> str:
    if not NAME_RE.fullmatch(value):
        raise TnlError(
            f"Invalid {kind} {value!r}: use 1-24 lowercase letters, digits, or hyphens"
        )
    return value


def libvirt_name(lab: str, item: str, kind: str) -> str:
    return f"{PREFIX}_{validate_name(lab, 'lab')}_{validate_name(item, kind)}"


def parse_name(full_name: str) -> tuple[str, str] | None:
    parts = full_name.split("_")
    if len(parts) != 3 or parts[0] != PREFIX:
        return None
    return parts[1], parts[2]


def find(lookup, name: str, missing_code: int):
    try:
        return lookup(name)
    except libvirt.libvirtError as exc:
        if exc.get_error_code() == missing_code:
            return None
        raise


@contextmanager
def connect() -> Generator[libvirt.virConnect, None, None]:
    try:
        conn = libvirt.open(URI)
    except libvirt.libvirtError as exc:
        raise TnlError(f"Failed to connect to libvirt at {URI}: {exc}") from exc
    try:
        yield conn
    finally:
        conn.close()


def domain(conn: libvirt.virConnect, lab: str, vm: str) -> libvirt.virDomain:
    dom = find(
        conn.lookupByName, libvirt_name(lab, vm, "vm"), libvirt.VIR_ERR_NO_DOMAIN
    )
    if dom is None:
        raise TnlError(f"VM {vm!r} not found in lab {lab!r}.")
    return dom


@dataclass(frozen=True)
class ExecResult:
    vm: str
    exit_code: int
    stdout: str
    stderr: str


Runner = Callable[[str, Sequence[str]], ExecResult]


def run_guest_command(
    lab: str, vm: str, path: str, args: Sequence[str], timeout_sec: float = 30.0
) -> ExecResult:
    request = json.dumps(
        {
            "execute": "guest-exec",
            "arguments": {"path": path, "arg": list(args), "capture-output": True},
        }
    )
    with connect() as conn:
        dom = domain(conn, lab, vm)
        try:
            pid = json.loads(libvirt_qemu.qemuAgentCommand(dom, request, 10, 0))[
                "return"
            ]["pid"]
            status_req = json.dumps(
                {"execute": "guest-exec-status", "arguments": {"pid": pid}}
            )
            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                status = json.loads(
                    libvirt_qemu.qemuAgentCommand(dom, status_req, 10, 0)
                )["return"]
                if status.get("exited"):
                    return ExecResult(
                        vm=vm,
                        exit_code=status.get("exitcode", -1),
                        stdout=base64.b64decode(status.get("out-data", "")).decode(
                            errors="replace"
                        ),
                        stderr=base64.b64decode(status.get("err-data", "")).decode(
                            errors="replace"
                        ),
                    )
                time.sleep(0.25)
        except libvirt.libvirtError as exc:
            raise TnlError(
                f"Guest agent error on {vm!r} (is qemu-guest-agent running?): {exc}"
            ) from exc
    raise TnlError(f"Command {path!r} timed out after {timeout_sec}s on {vm!r}.")


def guest(lab: str, vm: str) -> Runner:
    return lambda path, args: run_guest_command(lab, vm, path, args)


def ok(res: ExecResult, action: str) -> str:
    if res.exit_code != 0:
        raise TnlError(
            f"{action} failed on {res.vm!r}: {(res.stderr or res.stdout).strip()}"
        )
    return res.stdout
