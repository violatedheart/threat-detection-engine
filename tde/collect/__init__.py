"""Bounded collection pipeline and event-time replay."""

import asyncio
import json
import logging
from contextlib import suppress
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Checkpoint:
    source: str
    generation: str
    offset: int = 0
    marker: str = ""


@dataclass(frozen=True)
class Collected:
    raw: str | None
    source: Source
    checkpoint: Checkpoint | None = None
    host: str | None = None
    error: str | None = None


QueueItem = tuple[str | Event, Source] | Collected


@dataclass
class InputHealth:
    accepted: int = 0
    malformed: int = 0
    last_event: str | None = None


class Pipeline:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self.store = Store(config.database)
        self.detector = Detector(config)
        self.intel = Intel(config)
        self.alerts = AlertManager(config)
        self.queue: asyncio.Queue[QueueItem | None] = asyncio.Queue(config.queue_size)
        self.task: asyncio.Task | None = None
        self.revision = 0
        self.udp_dropped = 0
        self.changed = asyncio.Event()
        self.started = utc_now()
        self.source_issues: dict[str, str] = {}

    def record_source_issue(self, source: str, issue: str | None) -> None:
        previous = self.source_issues.get(source)
        if issue == previous:
            return
        if issue is None:
            self.source_issues.pop(source, None)
        else:
            self.source_issues[source] = issue
        self.notify()

    def initialize(self) -> None:
        self.store.initialize()
        with self.store.connect() as db:
            db.execute("INSERT OR IGNORE INTO metadata VALUES ('started_at', ?)", (iso_utc(utc_now()),))
            self.detector.behavior.restore(db)

    async def __aenter__(self) -> "Pipeline":
        await asyncio.to_thread(self.initialize)
        await asyncio.to_thread(self.export_dead_letters)
        self.task = asyncio.create_task(self._work())
        return self

    async def __aexit__(self, *_: object) -> None:
        if self.task and not self.task.done():
            await self.submit(None)
        if self.task:
            await self.task

    async def submit(self, item: QueueItem | None) -> None:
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
                await asyncio.to_thread(self.export_dead_letters)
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

    def checkpoint(self, source: str) -> Checkpoint | None:
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM input_checkpoints WHERE source=?", (source,)).fetchone()
        return Checkpoint(**dict(row)) if row else None

    def export_dead_letters(self) -> None:
        """Mirror committed failures to NDJSON. IDs identify retried exports."""
        try:
            with self.store.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                rows = db.execute("""
                    SELECT id, ts AS time, reason, raw FROM dead_records
                    WHERE exported=0 ORDER BY id LIMIT ?
                """, (self.config.batch_size,)).fetchall()
                if not rows:
                    return
                self.config.dead_letter.parent.mkdir(parents=True, exist_ok=True)
                with self.config.dead_letter.open("a", encoding="utf-8") as file:
                    file.writelines(json.dumps(dict(row)) + "\n" for row in rows)
                db.executemany("UPDATE dead_records SET exported=1 WHERE id=?", [(row["id"],) for row in rows])
        except OSError:
            LOG.warning("dead_letter_export_failed")

    def _write(self, records: list[QueueItem]) -> None:
        self.detector.refresh()
        self.intel.refresh()
        bad = []
        events = []
        checkpoints = {}
        health: dict[str, InputHealth] = {}
        for record in records:
            if isinstance(record, Collected):
                item, source = record.raw, record.source
                if record.checkpoint:
                    checkpoints[record.checkpoint.source] = record.checkpoint
                source_name = record.checkpoint.source if record.checkpoint else source
                if record.error:
                    bad.append((item or "", record.error))
                    health.setdefault(source_name, InputHealth()).malformed += 1
                    continue
                if item is None:
                    continue
            else:
                item, source = record
                source_name = source
            if isinstance(item, str) and is_zeek_header(item, source, self.config):
                continue
            try:
                event = item if isinstance(item, Event) else parse_line(item, source, self.config)
            except (ValueError, RecursionError, OverflowError, TypeError):
                bad.append((str(item)[:self.config.max_line_bytes], f"invalid {source} record"))
                health.setdefault(source_name, InputHealth()).malformed += 1
                continue
            if isinstance(record, Collected) and record.host and not event.host:
                event.host = record.host
            self.intel.enrich(event)
            events.append(event)
            sample = health.setdefault(event.source_type if source_name == "auto" else source_name, InputHealth())
            sample.accepted += 1
            sample.last_event = max(sample.last_event or "", iso_utc(event.timestamp))
        with self.store.connect() as db:
            for event in events:
                event_id = self.store.insert_event(db, event)
                if not self.alerts.allowed(event):
                    for rule in self.detector(event):
                        self.alerts.create(db, event_id, event, rule)
            self.detector.behavior.persist(db)
            if bad:
                stamp = iso_utc(utc_now())
                db.executemany("INSERT INTO dead_records(ts, raw, reason) VALUES (?, ?, ?)",
                               [(stamp, raw, reason) for raw, reason in bad])
                db.execute("""
                    INSERT INTO counters VALUES ('malformed', ?)
                    ON CONFLICT(key) DO UPDATE SET value = value + excluded.value
                """, (len(bad),))
            db.executemany("""
                INSERT INTO input_checkpoints VALUES (?, ?, ?, ?)
                ON CONFLICT(source) DO UPDATE SET generation=excluded.generation,
                offset=excluded.offset, marker=excluded.marker
            """, [(value.source, value.generation, value.offset, value.marker)
                  for value in checkpoints.values()])
            now = iso_utc(utc_now())
            db.executemany("""
                INSERT INTO source_health VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(source) DO UPDATE SET
                    last_input=excluded.last_input,
                    last_event=CASE WHEN excluded.last_event IS NOT NULL
                        AND (last_event IS NULL OR excluded.last_event>last_event)
                        THEN excluded.last_event ELSE last_event END,
                    accepted=accepted+excluded.accepted, malformed=malformed+excluded.malformed
            """, [(name, now, item.last_event, item.accepted, item.malformed) for name, item in health.items()])
        if bad:
            LOG.info("malformed_records", extra={"count": len(bad)})
            self.export_dead_letters()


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
