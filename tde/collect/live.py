"""Follow rotated files or accept optional loopback UDP syslog."""

import asyncio
import logging
import os
from pathlib import Path
from typing import BinaryIO

from tde.collect import Pipeline
from tde.config import Tail

LOG = logging.getLogger(__name__)


def identity(stat: os.stat_result) -> tuple[int, int]:
    return stat.st_dev, stat.st_ino


def open_rotatable(path: Path) -> BinaryIO:
    if os.name != "nt":
        return path.open("rb")
    import _winapi
    import msvcrt

    # Win32 sharing flags for read, write, and delete/rename.
    shared = 0x1 | 0x2 | 0x4
    handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, shared, 0, _winapi.OPEN_EXISTING, 0, 0)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _winapi.CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb")


async def tail_file(config: Tail, pipeline: Pipeline) -> None:
    """Track inode replacements and copy-truncate rotations without unbounded buffering."""
    file = None
    first_open = True
    prefix = b""
    limit = pipeline.config.max_line_bytes + 2
    oversized = False

    async def send(raw: bytes) -> None:
        await pipeline.submit((raw.decode("utf-8", errors="replace"), config.source))

    try:
        while True:
            try:
                stat = config.path.stat()
            except FileNotFoundError:
                stat = None
                first_open = False
            except OSError:
                LOG.warning("tail_stat_failed", extra={"path": str(config.path)})
                stat = None
            if file is None and stat:
                try:
                    file = open_rotatable(config.path)
                except OSError:
                    await asyncio.sleep(0.5)
                    continue
                if first_open and not config.from_start:
                    file.seek(0, os.SEEK_END)
                first_open = False
            if file is not None:
                opened = os.fstat(file.fileno())
                replaced = stat is not None and identity(stat) != identity(opened)
                truncated = opened.st_size < file.tell()
                if truncated:
                    file.seek(0)
                    prefix, oversized = b"", False
                chunk = file.read(65536)
                if chunk:
                    parts = chunk.split(b"\n")
                    for part in parts[:-1]:
                        if oversized or len(prefix) + len(part) > limit:
                            await pipeline.submit(("x" * limit, config.source))
                        else:
                            await send(prefix + part)
                        prefix, oversized = b"", False
                    part = parts[-1]
                    oversized = oversized or len(prefix) + len(part) > limit
                    if not oversized:
                        prefix += part
                    await asyncio.sleep(0)
                    continue
                if replaced:
                    if oversized:
                        await pipeline.submit(("x" * limit, config.source))
                    elif prefix:
                        await send(prefix)
                    file.close()
                    file = None
                    prefix, oversized = b"", False
                    continue
            await asyncio.sleep(0.25)
    finally:
        if file is not None:
            file.close()


class SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, pipeline: Pipeline) -> None:
        self.pipeline = pipeline

    def datagram_received(self, data: bytes, address: tuple[str, int]) -> None:
        try:
            self.pipeline.queue.put_nowait((data.decode("utf-8", errors="replace"), "auto"))
        except asyncio.QueueFull:
            self.pipeline.udp_dropped += 1
            if self.pipeline.udp_dropped == 1 or self.pipeline.udp_dropped % 1000 == 0:
                LOG.warning("syslog_queue_full", extra={"dropped": self.pipeline.udp_dropped})
