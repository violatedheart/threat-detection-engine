"""Local liveness, readiness, and opt-in collector silence notifications."""

import asyncio
import os
import sqlite3
import sys
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path

from tde.collect import Pipeline
from tde.config import Tail
from tde.intel import feed_ages
from tde.notify import queue_alert
from tde.schema import iso_utc, utc_now


def journal_fallback(pipeline: Pipeline, tail: Tail) -> bool:
    return (sys.platform.startswith("linux") and pipeline.config.journal.fallback_auth
            and tail.source == "auth" and not os.access(tail.path, os.R_OK))


def platform_tails(pipeline: Pipeline) -> list[Tail]:
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    return [tail for tail in pipeline.config.tails if not tail.platforms or system in tail.platforms]


def monitored_tails(pipeline: Pipeline) -> list[Tail]:
    return [tail for tail in platform_tails(pipeline) if not journal_fallback(pipeline, tail)]


def windows_channels(pipeline: Pipeline) -> list[str]:
    return pipeline.config.windows_events.channels if sys.platform == "win32" else []


def journal_active(pipeline: Pipeline) -> bool:
    config = pipeline.config
    fallback = any(journal_fallback(pipeline, tail) for tail in platform_tails(pipeline))
    return sys.platform.startswith("linux") and (config.journal.enabled or fallback)


def snapshot(pipeline: Pipeline) -> dict:
    config = pipeline.config
    configured = {
        f"file:{tail.path}": tail.silent_minutes if tail.silent_minutes is not None else config.source_silent_minutes
        for tail in monitored_tails(pipeline)
    }
    if journal_active(pipeline):
        configured["journald:" + ",".join(sorted(set(config.journal.units)))] = config.source_silent_minutes
    configured.update({f"winevent:{channel}": config.source_silent_minutes for channel in windows_channels(pipeline)})
    with pipeline.store.connect() as db:
        current = {row["source"]: dict(row) for row in db.execute("SELECT * FROM source_health ORDER BY source")}
    now = utc_now()
    sources = []
    for name in sorted(current.keys() | configured.keys()):
        row = current.get(name, {"source": name, "accepted": 0, "malformed": 0,
                                 "last_input": None, "last_event": None})
        last = datetime.fromisoformat(row["last_input"]) if row["last_input"] else pipeline.started
        limit = configured.get(name, 0)
        row["silent"] = bool(limit and now - last >= timedelta(minutes=limit))
        row["issue"] = pipeline.source_issues.get(name)
        total = row["accepted"] + row["malformed"]
        row["parse_error_rate"] = round(row["malformed"] / total, 4) if total else 0
        sources.append(row)
    size = 0
    for path in (pipeline.store.path, Path(f"{pipeline.store.path}-wal")):
        try:
            size += path.stat().st_size
        except FileNotFoundError:
            pass
    return {
        "queue_depth": pipeline.queue.qsize(), "queue_capacity": config.queue_size,
        "db_bytes": size, "udp_dropped": pipeline.udp_dropped, "started_at": iso_utc(pipeline.started),
        "sources": sources, "intel_feeds": feed_ages(config),
    }


def ready(pipeline: Pipeline) -> bool:
    if pipeline.task is None or pipeline.task.done():
        return False
    try:
        with pipeline.store.connect() as db:
            return db.execute("SELECT 1 FROM metadata WHERE key='started_at'").fetchone() is not None
    except sqlite3.Error:
        return False


def check_silent(pipeline: Pipeline) -> None:
    with pipeline.store.connect() as db:
        for source in snapshot(pipeline)["sources"]:
            if source["silent"]:
                name = source["source"]
                identifier = sha256(f"{name}\n{source['last_input'] or iso_utc(pipeline.started)}".encode()).hexdigest()
                queue_alert(db, pipeline.config, f"silence:{identifier}", f"silence:{name}", "high",
                            f"TDE log source silent · HIGH 75/100\nSource {name}\n"
                            f"Last input {source['last_input'] or 'none since startup'}\n"
                            f"{pipeline.config.notifications.dashboard_url}")


async def silence_worker(pipeline: Pipeline) -> None:
    while True:
        await asyncio.to_thread(check_silent, pipeline)
        await asyncio.sleep(30)
