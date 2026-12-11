"""Read dashboard data and manage the analyst workflow."""

import json
from datetime import datetime, timedelta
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
            ORDER BY id=? DESC, abs(unixepoch(ts)-unixepoch(?)), id LIMIT ?
        """, [*bounds, *params, alert["event_id"], alert["event_id"], alert["ts"],
              TIMELINE_LIMIT + 1]).fetchall()
        related = db.execute(f"""
            SELECT * FROM alerts WHERE ts BETWEEN ? AND ? AND id<>?
              AND (incident_id=? OR {predicate})
            ORDER BY abs(unixepoch(ts)-unixepoch(?)), id LIMIT ?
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
    payload = {"alert": alert, "timeline": timeline(store, alert)}
    body = json.dumps(payload, ensure_ascii=False, indent=2)
    if fmt == "json":
        return body + "\n"
    # Every record is rendered inside a literal code fence. JSON encodes embedded newlines.
    return f"# Threat Detection Engine investigation\n\nAlert `{alert['id']}`\n\n```json\n{body}\n```\n"
