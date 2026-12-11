"""Bounded collection pipeline and event-time replay."""

import asyncio
import json
import logging
from contextlib import suppress
from pathlib import Path
from time import monotonic

from tde.alert import AlertManager
from tde.config import Settings, Source
from tde.detect import Detector
from tde.intel import Intel
from tde.parse import is_zeek_header, parse_line
from tde.schema import Event, iso_utc, utc_now
from tde.store import Store

LOG = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self.store = Store(config.database)
        self.detector = Detector(config)
        self.intel = Intel(config)
        self.alerts = AlertManager(config)
        self.queue: asyncio.Queue[tuple[str | Event, Source] | None] = asyncio.Queue(config.queue_size)
        self.task: asyncio.Task | None = None
        self.revision = 0
        self.udp_dropped = 0
        self.changed = asyncio.Event()

    async def __aenter__(self) -> "Pipeline":
        await asyncio.to_thread(self.store.initialize)
        self.task = asyncio.create_task(self._work())
        return self

    async def __aexit__(self, *_: object) -> None:
        if self.task and not self.task.done():
            await self.submit(None)
        if self.task:
            await self.task

    async def submit(self, item: tuple[str | Event, Source] | None) -> None:
        """Wait for queue capacity while surfacing a failed worker promptly."""
        assert self.task is not None
        if self.task.done():
            self.task.result()
            raise RuntimeError("collector has stopped")
        try:
            self.queue.put_nowait(item)
        except asyncio.QueueFull:
            put = asyncio.create_task(self.queue.put(item))
            try:
                await asyncio.wait((put, self.task), return_when=asyncio.FIRST_COMPLETED)
                if self.task.done():
                    self.task.result()
            finally:
                if not put.done():
                    put.cancel()
                    with suppress(asyncio.CancelledError):
                        await put

    async def drain(self) -> None:
        assert self.task is not None
        joined = asyncio.create_task(self.queue.join())
        try:
            await asyncio.wait((self.task, joined), return_when=asyncio.FIRST_COMPLETED)
            if self.task.done():
                self.task.result()
        finally:
            if not joined.done():
                joined.cancel()
                with suppress(asyncio.CancelledError):
                    await joined

    def notify(self) -> None:
        self.revision += 1
        changed, self.changed = self.changed, asyncio.Event()
        changed.set()

    async def _work(self) -> None:
        while True:
            try:
                first = await asyncio.wait_for(self.queue.get(), timeout=1)
            except TimeoutError:
                if await asyncio.to_thread(self.detector.refresh):
                    self.notify()
                continue
            batch = [first]
            while batch[-1] is not None and len(batch) < self.config.batch_size:
                try:
                    batch.append(self.queue.get_nowait())
                except asyncio.QueueEmpty:
                    break
            stop = batch[-1] is None
            records = batch[:-1] if stop else batch
            if records:
                await asyncio.to_thread(self._write, records)
                self.notify()
            for _ in batch:
                self.queue.task_done()
            if stop:
                return

    def reject(self, bad: list[tuple[str, str]]) -> None:
        if bad:
            self.config.dead_letter.parent.mkdir(parents=True, exist_ok=True)
            with self.config.dead_letter.open("a", encoding="utf-8") as file:
                for raw, reason in bad:
                    file.write(json.dumps({
                        "time": iso_utc(utc_now()), "reason": reason, "raw": raw,
                    }) + "\n")
            LOG.info("malformed_records", extra={"count": len(bad)})

    def _write(self, records: list[tuple[str | Event, Source]]) -> None:
        self.detector.refresh()
        self.intel.refresh()
        bad = []
        events = []
        for item, source in records:
            if isinstance(item, str) and is_zeek_header(item, source, self.config):
                continue
            try:
                event = item if isinstance(item, Event) else parse_line(item, source, self.config)
            except (ValueError, RecursionError, OverflowError) as exc:
                bad.append((str(item)[:self.config.max_line_bytes], str(exc)[:300]))
                continue
            self.intel.enrich(event)
            events.append(event)
        with self.store.connect() as db:
            for event in events:
                event_id = self.store.insert_event(db, event)
                if not self.alerts.allowed(event):
                    for rule in self.detector(event):
                        self.alerts.create(db, event_id, event, rule)
            if bad:
                db.execute("""
                    INSERT INTO counters VALUES ('malformed', ?)
                    ON CONFLICT(key) DO UPDATE SET value = value + excluded.value
                """, (len(bad),))
        self.reject(bad)


def bounded_lines(file, limit: int):
    """Read at most one bounded prefix, consuming the rest of an oversized line."""
    while raw := file.readline(limit + 2):
        if len(raw.rstrip(b"\r\n")) > limit:
            remainder = raw
            while remainder and not remainder.endswith(b"\n"):
                remainder = file.readline(limit + 2)
            yield raw.decode("utf-8", errors="replace")
        else:
            yield raw.decode("utf-8", errors="replace")


async def replay(path: Path, pipeline: Pipeline, speed: float, source: Source = "auto") -> int:
    """Replay at a multiplier of event time. Zero processes as fast as possible."""
    clock = monotonic()
    origin = None
    count = 0
    with path.open("rb") as file:
        for raw in bounded_lines(file, pipeline.config.max_line_bytes):
            item: str | Event = raw
            line = raw.removesuffix("\n").removesuffix("\r")
            if speed and line:
                try:
                    item = parse_line(line, source, pipeline.config)
                    origin = origin or item.timestamp
                    target = (item.timestamp - origin).total_seconds() / speed
                    await asyncio.sleep(max(0, target - (monotonic() - clock)))
                except (ValueError, RecursionError, OverflowError):
                    pass
            await pipeline.submit((item, source))
            count += 1
    return count
