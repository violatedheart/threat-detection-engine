"""Persist related-alert groups using evidence shared within an event-time window."""

import sqlite3
from datetime import timedelta
from uuid import uuid4

from tde.schema import Event, iso_utc


def incident_keys(event: Event) -> list[tuple[str, str]]:
    keys = []
    if event.src_ip:
        keys.append(("src_ip", event.src_ip))
    if event.host and event.user:
        keys.append(("host_user", f"{event.host.casefold()}\x00{event.user.casefold()}"))
    if not keys and event.host:
        keys.append(("host", event.host.casefold()))
    if not keys and event.user:
        keys.append(("user", event.user.casefold()))
    return keys


def remember(db: sqlite3.Connection, incident: str, event: Event) -> None:
    stamp = iso_utc(event.timestamp)
    db.execute(
        "UPDATE incidents SET last_seen=max(last_seen, ?), first_seen=min(first_seen, ?) WHERE id=?",
        (stamp, stamp, incident),
    )
    db.executemany("""
        INSERT INTO incident_entities VALUES (?, ?, ?, ?)
        ON CONFLICT(incident_id, kind, value) DO UPDATE SET last_seen=max(last_seen, excluded.last_seen)
    """, [(incident, kind, value, stamp) for kind, value in incident_keys(event)])


def assign_incident(db: sqlite3.Connection, event: Event, window: int) -> tuple[str, int]:
    stamp = iso_utc(event.timestamp)
    cutoff = iso_utc(event.timestamp - timedelta(seconds=window))
    ceiling = iso_utc(event.timestamp + timedelta(seconds=window))
    matched = {
        row["incident_id"]
        for kind, value in incident_keys(event)
        for row in db.execute("""
            SELECT incident_id FROM incident_entities WHERE kind=? AND value=? AND last_seen BETWEEN ? AND ?
        """, (kind, value, cutoff, ceiling))
    }
    if not matched:
        incident = uuid4().hex
        db.execute("INSERT INTO incidents VALUES (?, ?, ?)", (incident, stamp, stamp))
    else:
        placeholders = ",".join("?" for _ in matched)
        ordered = db.execute(
            f"SELECT id FROM incidents WHERE id IN ({placeholders}) ORDER BY first_seen, id",
            tuple(matched),
        ).fetchall()
        incident = ordered[0]["id"]
        for row in ordered[1:]:
            merge(db, incident, row["id"])
    remember(db, incident, event)
    previous = db.execute("""
        SELECT count(*) FROM (
            SELECT DISTINCT rule_id FROM alerts
            WHERE incident_id=? AND ts BETWEEN ? AND ? LIMIT 3
        )
    """, (incident, cutoff, stamp)).fetchone()[0]
    return incident, previous


def merge(db: sqlite3.Connection, target: str, source: str) -> None:
    row = db.execute("SELECT first_seen, last_seen FROM incidents WHERE id=?", (source,)).fetchone()
    db.execute("UPDATE incidents SET first_seen=min(first_seen, ?), last_seen=max(last_seen, ?) WHERE id=?",
               (row["first_seen"], row["last_seen"], target))
    db.execute("UPDATE alerts SET incident_id=? WHERE incident_id=?", (target, source))
    db.execute("""
        INSERT INTO incident_entities
        SELECT ?, kind, value, last_seen FROM incident_entities WHERE incident_id=?
        ON CONFLICT(incident_id, kind, value) DO UPDATE SET last_seen=max(last_seen, excluded.last_seen)
    """, (target, source))
    db.execute("DELETE FROM incidents WHERE id=?", (source,))
