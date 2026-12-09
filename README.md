# tnl (Tiny Network Lab)

MCP servers for building isolated network labs on KVM/libvirt. VMs are copy-on-write clones of
golden qcow2 images on isolated L2 networks. They are configured with typed tools that run over the
QEMU Guest Agent, with no shell.

| Server      | Port  | Does |
|-------------|-------|------|
| `tnl-lab`   | 18701 | Lab lifecycle: images, networks, VMs, status, destroy |
| `tnl-linux` | 18702 | Linux guests: IPs, routes, forwarding, NAT, bridges, ping, services |

## Run

Needs a KVM host with libvirt, your user in the `libvirt` group, and `uv`.

```sh
uv run tnl
```

Add to your MCP client:

```json
{
  "mcpServers": {
    "tnl-lab":   { "type": "http", "url": "http://127.0.0.1:18701/mcp" },
    "tnl-linux": { "type": "http", "url": "http://127.0.0.1:18702/mcp" }
  }
}
```

## Golden images

A golden image is a prepared qcow2 that every lab VM is cloned from:

1. Install a Linux guest with `qemu-guest-agent` (enabled at boot), `iproute2`, and `nftables` for NAT.
2. Clear its machine ID so clones get their own (`truncate -s0 /etc/machine-id`, or `virt-sysprep`).
3. Shut it down and copy the qcow2 into the `default` storage pool (`/var/lib/libvirt/images`).
   Any `*.qcow2` there that isn't a VM's disk shows up in `list_base_images`.
4. Don't change an image once labs use it. Make a new file instead (e.g. `debian12-v2.qcow2`).

A VM attached to the network `default` (libvirt's NAT) gets internet access.

## Another guest OS

Copy `linux.py` to `<os>.py` and give it its own name, `PORT` and tools. Then add
`tnl-<os> = "tnl.<os>:main"` to `pyproject.toml` and add the server to `main.py`.
