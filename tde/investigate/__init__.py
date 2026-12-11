"""Read dashboard data and manage the analyst workflow."""

import json
import re
from datetime import datetime, timedelta
from html import escape
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

from tde.detect import Severity
from tde.schema import iso_utc, utc_now
from tde.store import Store

Status = Literal["new", "investigating", "resolved", "false_positive"]
TRANSITIONS = {
    "new": {"investigating"}, "investigating": {"resolved", "false_positive"},
    "resolved": set(), "false_positive": set(),
}
TIMELINE_LIMIT = 350


class Filters(BaseModel):
    severity: Severity | None = None
    status: Status | None = None
    hours: int = Field(24, ge=0, le=720)


class ResponseAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["block_ip", "allowlist_ip"]
    ip: IPvAnyAddress


class AlertPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: Status | None = None
    note: str | None = Field(default=None, min_length=1, max_length=4000)
    action: ResponseAction | None = None

    @model_validator(mode="after")
    def has_change(self) -> "AlertPatch":
        if self.status is None and self.note is None and self.action is None:
            raise ValueError("supply a status, note, or simulated action")
        return self


def alert_doc(row) -> dict:
    doc = dict(row)
    for key in ("tags", "factors"):
        doc[key] = json.loads(doc[key])
    doc.pop("fingerprint", None)
    return doc


def where(filters: Filters, time_range: bool = True) -> tuple[str, list]:
    terms = ["1=1"]
    params = []
    for field in ("severity", "status"):
        if value := getattr(filters, field):
            terms.append(f"{field}=?")
            params.append(value)
    if filters.hours and time_range:
        now = utc_now()
        terms.append("ts BETWEEN ? AND ?")
        params.extend([iso_utc(now - timedelta(hours=filters.hours)), iso_utc(now)])
    return " AND ".join(terms), params


def list_alerts(store: Store, filters: Filters, limit: int, offset: int) -> dict:
    predicate, params = where(filters)
    with store.connect() as db:
        db.execute("BEGIN")
        total = db.execute(f"SELECT count(*) FROM alerts WHERE {predicate}", params).fetchone()[0]
        rows = db.execute(
            f"SELECT * FROM alerts WHERE {predicate} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return {"items": [alert_doc(row) for row in rows], "total": total}


def stats(store: Store, filters: Filters) -> dict:
    predicate, params = where(filters)
    base, base_params = where(filters, time_range=False)
    now = utc_now()
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    today = iso_utc(now - timedelta(hours=24))
    yesterday = iso_utc(now - timedelta(hours=48))
    with store.connect() as db:
        db.execute("BEGIN")
        total, high = db.execute(f"""
            SELECT count(*), coalesce(sum(priority IN ('high', 'critical')), 0)
            FROM alerts WHERE {predicate}
        """, params).fetchone()
        delta = db.execute(f"""
            SELECT coalesce(sum(CASE WHEN ts>=? THEN 1 ELSE -1 END),0)
            FROM alerts WHERE {base} AND ts>=? AND ts<=?
        """, [today, *base_params, yesterday, iso_utc(now)]).fetchone()[0]
        count = db.execute("SELECT count(*) FROM events").fetchone()[0]
        malformed = db.execute("SELECT value FROM counters WHERE key='malformed'").fetchone()
        buckets = dict(db.execute(f"""
            SELECT substr(ts, 1, 13), count(*) FROM alerts WHERE {predicate} AND ts>=? AND ts<=?
            GROUP BY substr(ts, 1, 13)
        """, [*params, iso_utc(start), iso_utc(now)]))
        categories = dict(db.execute(
            f"SELECT category, count(*) FROM alerts WHERE {predicate} GROUP BY category", params
        ))
    return {
        "total_alerts": total, "delta_24h": delta, "high_risk_alerts": high,
        "events_analyzed": count, "malformed": malformed[0] if malformed else 0,
        "over_time": [{"time": iso_utc(start + timedelta(hours=i)),
                       "count": buckets.get(iso_utc(start + timedelta(hours=i))[:13], 0)}
                      for i in range(24)],
        "top_types": [{"category": key, "count": value, "percent": round(value / total * 100, 1)}
                      for key, value in sorted(categories.items(), key=lambda pair: (-pair[1], pair[0]))[:4]],
    }


def detail(store: Store, alert_id: str) -> dict | None:
    with store.connect() as db:
        db.execute("BEGIN")
        row = db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        result = alert_doc(row)
        result["event"] = json.loads(db.execute("SELECT doc FROM events WHERE id=?",
                                                (row["event_id"],)).fetchone()[0])
        result["notes"] = [dict(note) for note in db.execute(
            "SELECT ts, body FROM notes WHERE alert_id=? ORDER BY id", (alert_id,)
        )]
        result["actions"] = [dict(action) for action in db.execute(
            "SELECT ts, type, ip FROM actions WHERE alert_id=? ORDER BY id", (alert_id,)
        )]
        result["status_history"] = [dict(change) for change in db.execute(
            "SELECT ts, prior_status, status FROM status_history WHERE alert_id=? ORDER BY id",
            (alert_id,),
        )]
        return result


def timeline(store: Store, alert: dict) -> dict:
    stamp = datetime.fromisoformat(alert["ts"])
    bounds = [iso_utc(stamp - timedelta(minutes=15)), iso_utc(stamp + timedelta(minutes=15))]
    identities = [(name, alert[name]) for name in ("src_ip", "user", "host") if alert[name]]
    predicate = " OR ".join(f"{name}=?" for name, _ in identities) or "0=1"
    params = [value for _, value in identities]
    with store.connect() as db:
        db.execute("BEGIN")
        events = db.execute(f"""
            SELECT id, ts, doc FROM events
            WHERE ts BETWEEN ? AND ? AND ({predicate} OR id=?)
            ORDER BY id=? DESC, abs(julianday(ts)-julianday(?)), id LIMIT ?
        """, [*bounds, *params, alert["event_id"], alert["event_id"], alert["ts"],
              TIMELINE_LIMIT + 1]).fetchall()
        related = db.execute(f"""
            SELECT * FROM alerts WHERE ts BETWEEN ? AND ? AND id<>?
              AND (incident_id=? OR {predicate})
            ORDER BY abs(julianday(ts)-julianday(?)), id LIMIT ?
        """, [*bounds, alert["id"], alert["incident_id"], *params, alert["ts"],
              TIMELINE_LIMIT + 1]).fetchall()

    items = []
    for row in events[:TIMELINE_LIMIT]:
        event = json.loads(row["doc"])
        items.append({"time": row["ts"], "kind": "event", "id": row["id"], "data": event})
        items.extend({"time": row["ts"], "kind": "intel", "id": row["id"], "data": hit}
                     for hit in event["intel"])
    items.extend({"time": row["ts"], "kind": "alert", "id": row["id"], "data": alert_doc(row)}
                 for row in related[:TIMELINE_LIMIT])
    return {
        "items": sorted(items, key=lambda entry: (entry["time"], entry["kind"])),
        "truncated": len(events) > TIMELINE_LIMIT or len(related) > TIMELINE_LIMIT,
    }


def patch_alert(store: Store, alert_id: str, patch: AlertPatch) -> dict | None:
    stamp = iso_utc(utc_now())
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        old = db.execute("SELECT status FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if old is None:
            return None
        if patch.status and patch.status != old["status"]:
            if patch.status not in TRANSITIONS[old["status"]]:
                raise ValueError(f"Cannot change {old['status']} to {patch.status}")
            db.execute("UPDATE alerts SET status=? WHERE id=?", (patch.status, alert_id))
            db.execute("INSERT INTO status_history(alert_id, ts, prior_status, status) VALUES (?,?,?,?)",
                       (alert_id, stamp, old["status"], patch.status))
        if patch.note:
            db.execute("INSERT INTO notes(alert_id, ts, body) VALUES (?, ?, ?)",
                       (alert_id, stamp, patch.note))
        if patch.action:
            db.execute("INSERT INTO actions(alert_id, ts, type, ip) VALUES (?, ?, ?, ?)",
                       (alert_id, stamp, patch.action.type, str(patch.action.ip)))
    return detail(store, alert_id)


def report(store: Store, alert: dict, fmt: str) -> str:
    history = timeline(store, alert)
    if fmt == "json":
        return json.dumps({"alert": alert, "timeline": history}, ensure_ascii=False, indent=2) + "\n"

    def literal(value: object) -> str:
        visible = escape(" ".join(str(value).splitlines()), quote=False)
        return re.sub(r"([\\`*_{}\[\]()#+.!|~-])", r"\\\1", visible)

    def bullet(*parts: object) -> str:
        return "- " + " · ".join(literal(value) for value in parts)

    def section(title: str, rows: list[str]) -> list[str]:
        return ["", f"## {title}", "", *(rows or ["None recorded."])]

    summary = [
        ("Alert", alert["id"]), ("Incident", alert["incident_id"]), ("Detection", alert["title"]),
        ("Description", alert["description"]), ("First seen UTC", alert["ts"]),
        ("Last seen UTC", alert["last_seen"]), ("Severity", alert["severity"].title()),
        ("Priority", f"{alert['priority'].title()} {alert['score']}/100"),
        ("Source IP", alert["src_ip"]), ("Host", alert["host"]), ("User", alert["user"]),
        ("Occurrences", alert["occurrences"]), ("Status", alert["status"].replace("_", " ").title()),
        ("ATT&CK", ", ".join(alert["tags"])),
    ]
    lines = ["# Threat Detection Engine investigation"]
    lines.extend(section("Alert summary", [bullet(label, value) for label, value in summary if value]))
    lines.extend(section("Status history", [
        bullet(row["ts"], row["prior_status"], row["status"]) for row in alert["status_history"]
    ]))
    lines.extend(section("Analyst notes", [bullet(note["ts"], note["body"]) for note in alert["notes"]]))
    lines.extend(section("Simulated response", [
        bullet(action["ts"], action["type"], action["ip"]) for action in alert["actions"]
    ]))
    entries = []
    for item in history["items"]:
        data = item["data"]
        match item["kind"]:
            case "event":
                entries.append(bullet(item["time"], data["source_type"], data["event_action"],
                                      data["host"] or "unknown host"))
            case "intel":
                entries.append(bullet(item["time"], "Intel", data["value"], data["feed"],
                                      f"{data['reputation']}/100"))
            case "alert":
                entries.append(bullet(item["time"], "Related alert", data["title"], item["id"]))
    lines.extend(section("Timeline", entries))
    if history["truncated"]:
        lines += ["", "The timeline contains the nearest records to the alert timestamp."]
    raw = [item["data"]["raw"] for item in history["items"] if item["kind"] == "event"]
    # JSON encodes newlines, so raw evidence cannot close its Markdown code fence.
    lines.extend(section("Raw events", ["```json", json.dumps(raw, indent=2), "```"]))
    return "\n".join(lines) + "\n"
