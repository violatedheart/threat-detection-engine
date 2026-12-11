"""Apply alert policy, persist deduplication state, and assign priority."""

import json
import sqlite3
from datetime import timedelta
from fnmatch import fnmatchcase
from ipaddress import ip_address, ip_network
from uuid import uuid4

from tde.alert.evidence import evidence
from tde.config import Allowlist, Settings
from tde.correlate import assign_incident, host_scoped_source_ip, remember
from tde.detect import Rule
from tde.detect.windows import entity
from tde.notify import queue_alert
from tde.schema import Event, iso_utc, utc_now
from tde.score import priority, score_alert


def suppression_entity(host: str | None, user: str | None, source_ip: str | None) -> str | None:
    """Choose the same stable scope for stored alerts and candidate events."""
    if source_ip and not host_scoped_source_ip(source_ip):
        key = ["src_ip", source_ip]
    elif host:
        key = ["host_user", host.casefold(), (user or "").casefold()]
    elif user:
        key = ["user", user.casefold()]
    else:
        return None
    return json.dumps(key, separators=(",", ":"))


class AlertManager:
    def __init__(self, config: Settings) -> None:
        self.config = config
        cfg = config.allowlist if isinstance(config.allowlist, Allowlist) else Allowlist(networks=config.allowlist)
        self.allowlist = tuple(ip_network(entry, strict=False) for entry in cfg.networks)
        self.trusted_users = {user.casefold() for user in cfg.users}
        self.trusted_hosts = {host.casefold() for host in cfg.hosts}
        self.jobs = cfg.scheduled_jobs

    def allowed(self, event: Event) -> bool:
        ips = [ip_address(value) for value in (event.src_ip, event.dst_ip) if value]
        if ((event.user or "").casefold() in self.trusted_users
                or (event.host or "").casefold() in self.trusted_hosts
                or any(ip in network for ip in ips for network in self.allowlist)):
            return True
        return bool(event.command_line) and any(
            (job.user is None or job.user.casefold() == (event.user or "").casefold())
            and (job.host is None or job.host.casefold() == (event.host or "").casefold())
            and fnmatchcase(event.command_line, job.command)
            for job in self.jobs
        )

    def create(self, db: sqlite3.Connection, event_id: int, event: Event, rule: Rule) -> None:
        today = utc_now().date()
        scope = suppression_entity(event.host, event.user, event.src_ip)
        if any(
            (item.rule_id in ("*", rule.id)) and getattr(event, item.field) == item.value
            and (item.expires is None or item.expires >= today)
            for item in self.config.suppressions
        ) or (scope and db.execute("""
            SELECT 1 FROM analyst_suppressions WHERE rule_id=? AND entity=? AND (expires IS NULL OR expires>=?)
        """, (rule.id, scope, today.isoformat())).fetchone()):
            db.execute("""
                INSERT INTO counters VALUES ('suppressed', 1)
                ON CONFLICT(key) DO UPDATE SET value=value+1
            """)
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
        alert_id = uuid4().hex
        alert_priority = priority(score)
        db.execute("""
            INSERT INTO alerts (
                id,event_id,ts,rule_id,title,description,severity,category,src_ip,user,host,
                status,score,priority,incident_id,fingerprint,last_seen,occurrences,tags,factors,evidence
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (alert_id, event_id, ts, rule.id, rule.title, rule.description, rule.severity,
              rule.category, event.src_ip, event.user, event.host, "new", score, alert_priority,
              incident_id, fingerprint, ts, 1, json.dumps(rule.tags), json.dumps(factors),
              json.dumps(evidence(event, rule))))
        queue_alert(db, self.config, alert_id, fingerprint, alert_priority,
                    f"{rule.title} · {alert_priority.upper()} {score}/100\n"
                    f"Source {event.src_ip or 'n/a'} · Host {event.host or 'n/a'} · User {event.user or 'n/a'}\n"
                    f"{rule.description}\n{self.config.notifications.dashboard_url.rstrip('/')}/#alerts?alert={alert_id}")
