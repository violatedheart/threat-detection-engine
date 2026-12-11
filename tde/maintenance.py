"""Transactional retention, daily rollups and online SQLite snapshots."""

import asyncio
import json
import logging
import shutil
import sqlite3
import tempfile
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from tde.config import Settings
from tde.schema import iso_utc, utc_now
from tde.store import Store

LOG = logging.getLogger(__name__)
CHUNK = 1000
BACKUP_FORMAT = "%Y%m%dT%H%M%S-%fZ"
ROLLUP = """
    INSERT INTO daily_counts VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(day, kind, category, severity, priority, status) DO UPDATE SET total=total+excluded.total
"""


def config_without_secrets(data):
    if isinstance(data, dict):
        redacted = {"ingest_key", "abuseipdb_key", "virustotal_key", "password", "password_hash", "token",
                    "api_key", "smtp_password", "authorization"}
        return {key: config_without_secrets(value) for key, value in data.items() if str(key).lower() not in redacted}
    if isinstance(data, list):
        return [config_without_secrets(value) for value in data]
    return data


def backup(store: Store, config: Settings) -> Path:
    root = config.retention.backup_dir or store.path.parent / "backups"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    saved = root / utc_now().strftime(BACKUP_FORMAT)
    # A temporary directory on the same filesystem keeps publication atomic.
    with tempfile.TemporaryDirectory(dir=root, prefix=".tde-backup-") as staging:
        pending = Path(staging) / "snapshot"
        pending.mkdir(mode=0o700)
        with store.connect() as source, closing(sqlite3.connect(pending / "tde.sqlite3")) as target:
            source.backup(target, pages=128, sleep=0.05)
            if target.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("snapshot did not pass SQLite integrity checks")
        values = (yaml.safe_load(config.config_path.read_text(encoding="utf-8")) if config.config_path
                  else config.model_dump(mode="json", exclude={"ingest_key", "abuseipdb_key", "virustotal_key"}))
        (pending / "config.yaml").write_text(yaml.safe_dump(config_without_secrets(values)), encoding="utf-8")
        pending.replace(saved)
    return saved


def restore(snapshot: Path, destination: Path, config_out: Path | None = None) -> None:
    db = snapshot / "tde.sqlite3"
    if not db.is_file() or not (snapshot / "config.yaml").is_file():
        raise ValueError("invalid TDE backup directory")
    if destination.exists() or (config_out and config_out.exists()):
        raise FileExistsError("restore requires fresh destination paths")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as source:
        if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("backup did not pass SQLite integrity checks")
        if source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alerts'").fetchone() is None:
            raise ValueError("backup does not contain a TDE database")
        with destination.open("xb"):
            pass
        with closing(sqlite3.connect(destination)) as target:
            source.backup(target)
    if config_out:
        with config_out.open("x", encoding="utf-8") as output:
            output.write((snapshot / "config.yaml").read_text(encoding="utf-8"))


def rotate_backups(store: Store, config: Settings, now: datetime) -> None:
    root = config.retention.backup_dir or store.path.parent / "backups"
    cutoff = now - timedelta(days=config.retention.backup_days)
    if not root.is_dir():
        return
    for item in root.iterdir():
        try:
            stamp = datetime.strptime(item.name, BACKUP_FORMAT).replace(tzinfo=UTC)
        except ValueError:
            continue
        if stamp < cutoff and item.is_dir() and not item.is_symlink() and item.resolve().parent == root.resolve():
            if (item / "tde.sqlite3").is_file() and (item / "config.yaml").is_file():
                shutil.rmtree(item)


def prune_alerts(store: Store, cutoff: str) -> int:
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute("""
            SELECT id, ts, category, severity, priority, status FROM alerts WHERE ts<?
            ORDER BY ts LIMIT ?
        """, (cutoff, CHUNK)).fetchall()
        buckets = Counter((row["ts"][:10], "alerts", row["category"], row["severity"],
                           row["priority"], row["status"]) for row in rows)
        db.executemany(ROLLUP, [(*key, count) for key, count in buckets.items()])
        ids = [(row["id"],) for row in rows]
        for table in ("notes", "actions", "status_history", "analyst_audit"):
            db.executemany(f"DELETE FROM {table} WHERE alert_id=?", ids)
        db.executemany("DELETE FROM alerts WHERE id=?", ids)
        db.execute("DELETE FROM incidents WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE alerts.incident_id=incidents.id)")
        return len(rows)


def prune_events(store: Store, cutoff: str) -> int:
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute("""
            SELECT id, ts, src_ip, user, host, doc FROM events WHERE archived=0 AND ts<?
            ORDER BY ts LIMIT ?
        """, (cutoff, CHUNK)).fetchall()
        buckets = Counter((row["ts"][:10], "events", "", "", "", "") for row in rows)
        db.executemany(ROLLUP, [(*key, count) for key, count in buckets.items()])
        for row in rows:
            document = json.loads(row["doc"])
            lean = {key: document.get(key) for key in (
                "source_type", "event_action", "event_category", "outcome", "file_hash", "dst_ip", "dst_domain",
            )}
            lean.update({"@timestamp": row["ts"], "host": row["host"], "user": row["user"],
                         "src_ip": row["src_ip"], "message": "Raw log expired", "raw": "", "intel": []})
            db.execute("UPDATE events SET archived=1, doc=? WHERE id=?", (json.dumps(lean), row["id"]))
        removed = db.execute("""
            DELETE FROM events WHERE id IN (
                SELECT id FROM events WHERE archived=1
                AND NOT EXISTS (SELECT 1 FROM alerts WHERE alerts.event_id=events.id) LIMIT ?
            )
        """, (CHUNK,))
        return max(len(rows), removed.rowcount)


def used_size(store: Store) -> tuple[int, int]:
    with store.connect() as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        free = db.execute("PRAGMA freelist_count").fetchone()[0]
        size = db.execute("PRAGMA page_size").fetchone()[0]
    return (pages - free) * size, free * size


def prune_dead_letter_mirror(path: Path, cutoff: str) -> None:
    if not path.is_file():
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as staged:
        pending = Path(staged.name)
        with path.open(encoding="utf-8") as original:
            for raw in original:
                try:
                    stamp = json.loads(raw)["time"]
                except (ValueError, KeyError, TypeError):
                    continue
                if isinstance(stamp, str) and stamp >= cutoff:
                    staged.write(raw)
    pending.replace(path)


def maintain(store: Store, config: Settings, now: datetime | None = None) -> dict:
    now = now or utc_now()
    stamp = iso_utc(now)
    saved = backup(store, config)
    rotate_backups(store, config, now)
    for work, days in ((prune_alerts, config.retention.alert_days), (prune_events, config.retention.raw_days)):
        cutoff = iso_utc(now - timedelta(days=days))
        while work(store, cutoff) == CHUNK:
            pass
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        cutoff = iso_utc(now - timedelta(days=config.retention.raw_days))
        prune_dead_letter_mirror(config.dead_letter, cutoff)
        db.execute("DELETE FROM dead_records WHERE exported=1 AND ts<?", (cutoff,))
        db.execute("DELETE FROM notification_outbox WHERE state!='pending' AND created<?",
                   (iso_utc(now - timedelta(days=7)),))
        db.execute("DELETE FROM notification_deliveries WHERE ts<?", (iso_utc(now - timedelta(days=2)),))
        db.execute("DELETE FROM analyst_audit WHERE alert_id IS NULL AND ts<?",
                   (iso_utc(now - timedelta(days=config.retention.alert_days)),))
    cap = config.retention.max_db_mb * 1024 * 1024
    forever = "9999-01-01"
    used, free = used_size(store)
    while used > cap:
        removed = prune_events(store, forever) or prune_alerts(store, forever)
        if not removed:
            break
        used, free = used_size(store)
    with store.connect() as db:
        db.execute("PRAGMA wal_checkpoint(PASSIVE)")
        if free >= 8 * 1024 * 1024 or used + free > cap:
            db.execute("VACUUM")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('last_maintenance', ?)", (stamp,))
    return {"backup": str(saved), "bytes_used": used, "over_cap": used > cap}


async def maintenance_worker(store: Store, config: Settings) -> None:
    while True:
        try:
            with store.connect() as db:
                row = db.execute("SELECT value FROM metadata WHERE key='last_maintenance'").fetchone()
            if row is None or utc_now() - datetime.fromisoformat(row["value"]) >= timedelta(days=1):
                await asyncio.to_thread(maintain, store, config)
                LOG.info("maintenance_completed")
        except (OSError, sqlite3.Error, ValueError) as exc:
            LOG.warning("maintenance_failed", extra={"reason": type(exc).__name__})
        await asyncio.sleep(60)
