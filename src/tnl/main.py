import anyio
import libvirt

from tnl import lab, linux
from tnl.common import logger


async def _serve() -> None:
    async with anyio.create_task_group() as tg:
        for server in (lab, linux):
            tg.start_soon(
                lambda s=server: s.mcp.run_streamable_http_async(host="127.0.0.1", port=s.PORT)
            )


def main() -> None:
    libvirt.registerErrorHandler(lambda _ctx, err: logger.debug("libvirt: %s", err), None)
    anyio.run(_serve)
