"""Apply alert policy, persist deduplication state, and assign priority."""

import json
import sqlite3
from datetime import timedelta
from ipaddress import ip_address, ip_network
from uuid import uuid4

from tde.config import Settings
from tde.correlate import assign_incident, remember
from tde.detect import Rule
from tde.detect.windows import entity
from tde.schema import Event, iso_utc
from tde.score import priority, score_alert


class AlertManager:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self.allowlist = tuple(ip_network(entry, strict=False) for entry in config.allowlist)

    def allowed(self, event: Event) -> bool:
        ips = [ip_address(value) for value in (event.src_ip, event.dst_ip) if value]
        return any(ip in network for ip in ips for network in self.allowlist)

    def create(self, db: sqlite3.Connection, event_id: int, event: Event, rule: Rule) -> None:
        if any(
            (item.rule_id in ("*", rule.id)) and getattr(event, item.field) == item.value
            for item in self.config.suppressions
        ):
            return

        ts = iso_utc(event.timestamp)
        key = entity(event, rule.group_by or ["src_ip", "user", "host"])
        if not any(key):
            key = tuple(value for value in (event.src_ip, event.user, event.host) if value)
        if not key:
            key = (event_id,)
        fingerprint = json.dumps((rule.id, key), separators=(",", ":"))
        cooldown = rule.cooldown if rule.cooldown is not None else self.config.cooldown
        cutoff = iso_utc(event.timestamp - timedelta(seconds=cooldown))
        ceiling = iso_utc(event.timestamp + timedelta(seconds=cooldown))
        duplicate = db.execute("""
            SELECT id, incident_id FROM alerts WHERE fingerprint=? AND last_seen BETWEEN ? AND ?
            ORDER BY last_seen DESC LIMIT 1
        """, (fingerprint, cutoff, ceiling)).fetchone()
        if duplicate and cooldown:
            db.execute("UPDATE alerts SET occurrences=occurrences+1, last_seen=max(last_seen, ?) WHERE id=?",
                       (ts, duplicate["id"]))
            remember(db, duplicate["incident_id"], event)
            return

        incident_id, previous = assign_incident(db, event, self.config.incident_window)
        score, factors = score_alert(event, rule, self.config, previous)
        db.execute("""
            INSERT INTO alerts (
                id,event_id,ts,rule_id,title,description,severity,category,src_ip,user,host,
                status,score,priority,incident_id,fingerprint,last_seen,occurrences,tags,factors
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (uuid4().hex, event_id, ts, rule.id, rule.title, rule.description, rule.severity,
              rule.category, event.src_ip, event.user, event.host, "new", score, priority(score),
              incident_id, fingerprint, ts, 1, json.dumps(rule.tags), json.dumps(factors)))
