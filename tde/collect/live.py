"""Follow rotated files or accept optional loopback UDP syslog."""

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import stat
from pathlib import Path
from typing import BinaryIO

from tde.collect import Checkpoint, Collected, Pipeline
from tde.config import Journal, Tail
from tde.schema import utc_now

LOG = logging.getLogger(__name__)
BLOCK = 65536
ANCHOR_BYTES = 64


def identity(stat: os.stat_result) -> str:
    return f"{stat.st_dev}:{stat.st_ino}"


def open_rotatable(path: Path) -> BinaryIO:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise OSError("log source must be a regular file")
        return os.fdopen(fd, "rb", buffering=0)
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
    return os.fdopen(fd, "rb", buffering=0)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def boundary(file: BinaryIO, offset: int) -> bytes:
    size = min(ANCHOR_BYTES, offset)
    file.seek(offset - size)
    data = file.read(size)
    file.seek(offset)
    return data


def rotated_paths(path: Path) -> list[Path]:
    """List common uncompressed logrotate names from oldest to newest."""
    candidates = []
    with os.scandir(path.parent) as siblings:
        for sibling in siblings:
            if not sibling.name.startswith(path.name):
                continue
            suffix = sibling.name[len(path.name):]
            if re.fullmatch(r"[.-]\d+(?:[-_.]\d+)*", suffix) and sibling.is_file(follow_symlinks=False):
                candidates.append((sibling.stat().st_mtime_ns, sibling.name, Path(sibling.path)))
    return [candidate[2] for candidate in sorted(candidates)]


def open_generation(path: Path, saved: Checkpoint | None, initial_end: bool) -> tuple[BinaryIO, Path]:
    """Resume an available inode, or recover a copy-truncate archive by its boundary."""
    current = open_rotatable(path)
    if not saved:
        if initial_end:
            current.seek(0, os.SEEK_END)
        return current, path
    stat = os.fstat(current.fileno())
    if (identity(stat) == saved.generation and stat.st_size >= saved.offset
            and digest(boundary(current, saved.offset)) == saved.marker):
        return current, path
    current.seek(0)
    for rotated in reversed(rotated_paths(path)):
        try:
            candidate = open_rotatable(rotated)
        except OSError:
            continue
        stat = os.fstat(candidate.fileno())
        inode_match = identity(stat) == saved.generation
        if stat.st_size >= saved.offset and (inode_match or saved.offset > 0):
            if digest(boundary(candidate, saved.offset)) == saved.marker:
                current.close()
                return candidate, rotated
        candidate.close()
    LOG.info("tail_started_new_generation", extra={"path": str(path)})
    return current, path


def next_generation(path: Path, archive: Path, generation: str) -> Path:
    chain = [*rotated_paths(path), path]
    if archive == path:
        for candidate in chain[:-1]:
            try:
                if identity(candidate.stat()) == generation:
                    archive = candidate
                    break
            except FileNotFoundError:
                continue
        else:
            return path
    return chain[chain.index(archive) + 1] if archive in chain else path


async def tail_file(config: Tail, pipeline: Pipeline) -> None:
    """Commit complete records and byte checkpoints together in SQLite."""
    source = f"file:{config.path}"
    saved = await asyncio.to_thread(pipeline.checkpoint, source)
    file = None
    initial = saved is None
    archive = config.path
    limit = pipeline.config.max_line_bytes + 2
    pending = b""
    rolling = b""
    oversized = False

    async def submit(offset: int, marker: bytes, raw: bytes | None = None, error: str | None = None) -> None:
        nonlocal saved
        saved = Checkpoint(source, generation, offset, digest(marker))
        text = raw.decode("utf-8", errors="replace") if raw is not None else None
        await pipeline.submit(Collected(text, config.source, saved, config.host, error))

    try:
        while True:
            try:
                if file is None:
                    file, archive = open_generation(config.path, saved, initial and not config.from_start)
                    initial = False
                    generation = identity(os.fstat(file.fileno()))
                    rolling = boundary(file, file.tell())
                    await submit(file.tell(), rolling)
                offset = file.tell()
                opened = os.fstat(file.fileno())
                if opened.st_size < offset or boundary(file, offset) != rolling:
                    file.close()
                    file = None
                    pending, oversized = b"", False
                    continue
                chunk = file.read(BLOCK)
                if chunk:
                    segments = chunk.split(b"\n")
                    for part in segments[:-1]:
                        offset += len(part) + 1
                        rolling = (rolling + part + b"\n")[-ANCHOR_BYTES:]
                        oversized = oversized or len(pending) + len(part) > limit
                        await submit(offset, rolling, pending + part[:max(0, limit - len(pending))],
                                     "record is too large" if oversized else None)
                        pending, oversized = b"", False
                    part = segments[-1]
                    rolling = (rolling + part)[-ANCHOR_BYTES:]
                    oversized = oversized or len(pending) + len(part) > limit
                    pending += part[:max(0, limit - len(pending))]
                    await asyncio.sleep(0)
                    continue
                current = config.path.stat()
                if identity(current) != generation:
                    if pending or oversized:
                        await submit(offset, rolling, pending, "record is too large" if oversized else None)
                    successor = next_generation(config.path, archive, generation)
                    file.close()
                    file = None
                    pending, oversized = b"", False
                    file = open_rotatable(successor)
                    archive = successor
                    generation = identity(os.fstat(file.fileno()))
                    rolling = b""
                    await submit(0, rolling)
                    continue
            except FileNotFoundError:
                initial = False
            except OSError:
                LOG.warning("tail_read_failed", extra={"path": str(config.path)})
                if file is not None:
                    file.close()
                    file = None
                pending, oversized = b"", False
                await asyncio.sleep(0.75)
            await asyncio.sleep(0.25)
    finally:
        if file is not None:
            file.close()


async def follow_journal(config: Journal, pipeline: Pipeline) -> None:
    executable = shutil.which("journalctl")
    if not executable:
        LOG.error("journalctl_unavailable")
        return
    key = "journald:" + ",".join(sorted(set(config.units)))
    base = [executable, "--no-pager", "--output=json",
            "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_HOSTNAME,_COMM,_SYSTEMD_UNIT"]
    for unit in config.units:
        base.append(f"--unit={unit}")
    initial = await asyncio.to_thread(pipeline.checkpoint, key)
    if initial is None and not config.from_start:
        marker = Checkpoint(key, "initial-time", marker=f"@{utc_now().timestamp():.6f}")
        await pipeline.submit(Collected(None, "journal", marker))
        await pipeline.drain()
    while True:
        saved = await asyncio.to_thread(pipeline.checkpoint, key)
        position = ["--no-tail"]
        if saved:
            position.append(f"--since={saved.marker}" if saved.generation == "initial-time"
                            else f"--after-cursor={saved.generation}")
        process = await asyncio.create_subprocess_exec(
            *base, "--follow", *position, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=BLOCK,
        )
        try:
            assert process.stdout is not None
            while True:
                try:
                    line = await process.stdout.readuntil(b"\n")
                except asyncio.IncompleteReadError:
                    break
                except asyncio.LimitOverrunError as exc:
                    await process.stdout.readexactly(exc.consumed)
                    while True:
                        try:
                            await process.stdout.readuntil(b"\n")
                            break
                        except asyncio.LimitOverrunError as chunk:
                            await process.stdout.readexactly(chunk.consumed)
                        except asyncio.IncompleteReadError:
                            break
                    await pipeline.submit(Collected("", "journal", error="journal record is too large"))
                    continue
                raw = line.decode("utf-8", errors="replace")
                try:
                    cursor = json.loads(raw)["__CURSOR"]
                    if not isinstance(cursor, str) or not cursor:
                        raise ValueError("missing journal cursor")
                except (ValueError, KeyError, TypeError, RecursionError):
                    await pipeline.submit(Collected(raw, "journal", error="invalid journal cursor"))
                    continue
                await pipeline.submit(Collected(raw, "journal", Checkpoint(key, cursor)))
        finally:
            if process.returncode is None:
                process.terminate()
                await process.wait()
        LOG.warning("journal_stream_stopped")
        await asyncio.sleep(5)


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
