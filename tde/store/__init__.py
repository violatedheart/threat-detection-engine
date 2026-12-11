"""SQLite schema and transactional write batches."""

import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from tde.schema import Event, iso_utc


class Store:
    def __init__(self, database: Path) -> None:
        self.path = database

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, src_ip TEXT,
                    user TEXT, host TEXT, doc TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
                CREATE INDEX IF NOT EXISTS events_src ON events(src_ip, ts);
                CREATE INDEX IF NOT EXISTS events_user ON events(user, ts);
                CREATE INDEX IF NOT EXISTS events_host ON events(host, ts);
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incident_entities (
                    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
                    kind TEXT NOT NULL, value TEXT NOT NULL, last_seen TEXT NOT NULL,
                    PRIMARY KEY (incident_id, kind, value)
                );
                CREATE INDEX IF NOT EXISTS incident_match ON incident_entities(kind, value, last_seen);
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY, event_id INTEGER NOT NULL REFERENCES events(id),
                    ts TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
                    description TEXT NOT NULL, severity TEXT NOT NULL, category TEXT NOT NULL,
                    src_ip TEXT, user TEXT, host TEXT, status TEXT NOT NULL,
                    score INTEGER NOT NULL, priority TEXT NOT NULL,
                    incident_id TEXT NOT NULL REFERENCES incidents(id),
                    fingerprint TEXT NOT NULL, last_seen TEXT NOT NULL,
                    occurrences INTEGER NOT NULL, tags TEXT NOT NULL, factors TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS alerts_dedup ON alerts(fingerprint, last_seen);
                CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
                CREATE INDEX IF NOT EXISTS alerts_incident ON alerts(incident_id, ts);
                CREATE INDEX IF NOT EXISTS alerts_event ON alerts(event_id);
                CREATE INDEX IF NOT EXISTS alerts_src ON alerts(src_ip, ts);
                CREATE INDEX IF NOT EXISTS alerts_user ON alerts(user, ts);
                CREATE INDEX IF NOT EXISTS alerts_host ON alerts(host, ts);
                CREATE TABLE IF NOT EXISTS notes (
                    id INTEGER PRIMARY KEY, alert_id TEXT NOT NULL REFERENCES alerts(id),
                    ts TEXT NOT NULL, body TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS analyst_audit (
                    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL,
                    operation TEXT NOT NULL, alert_id TEXT, details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS audit_by_time ON analyst_audit(ts);
                CREATE INDEX IF NOT EXISTS audit_alert ON analyst_audit(alert_id);
                CREATE INDEX IF NOT EXISTS notes_alert ON notes(alert_id, id);
                CREATE TABLE IF NOT EXISTS actions (
                    id INTEGER PRIMARY KEY, alert_id TEXT NOT NULL REFERENCES alerts(id),
                    ts TEXT NOT NULL, type TEXT NOT NULL, ip TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS actions_alert ON actions(alert_id, id);
                CREATE TABLE IF NOT EXISTS status_history (
                    id INTEGER PRIMARY KEY, alert_id TEXT NOT NULL REFERENCES alerts(id),
                    ts TEXT NOT NULL, prior_status TEXT NOT NULL, status TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS history_alert ON status_history(alert_id, id);
                CREATE TABLE IF NOT EXISTS counters (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS daily_counts (
                    day TEXT NOT NULL, kind TEXT NOT NULL, category TEXT NOT NULL,
                    severity TEXT NOT NULL, priority TEXT NOT NULL, status TEXT NOT NULL, total INTEGER NOT NULL,
                    PRIMARY KEY (day, kind, category, severity, priority, status)
                );
                CREATE TABLE IF NOT EXISTS analyst_suppressions (
                    rule_id TEXT NOT NULL, entity TEXT NOT NULL, expires TEXT, created_at TEXT NOT NULL,
                    alert_id TEXT NOT NULL, PRIMARY KEY (rule_id, entity)
                );
                CREATE TABLE IF NOT EXISTS baselines (
                    kind TEXT NOT NULL, entity TEXT NOT NULL, doc TEXT NOT NULL, updated TEXT NOT NULL,
                    PRIMARY KEY (kind, entity)
                );
                CREATE TABLE IF NOT EXISTS notification_outbox (
                    id INTEGER PRIMARY KEY, channel TEXT NOT NULL, alert_id TEXT NOT NULL,
                    topic TEXT NOT NULL, created TEXT NOT NULL, due TEXT NOT NULL,
                    message TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'pending', UNIQUE (channel, alert_id)
                );
                CREATE INDEX IF NOT EXISTS outbox_due ON notification_outbox(channel, state, due);
                CREATE INDEX IF NOT EXISTS outbox_topic ON notification_outbox(channel, topic, created);
                CREATE TABLE IF NOT EXISTS notification_deliveries (channel TEXT NOT NULL, ts TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS delivery_times ON notification_deliveries(channel, ts);
                CREATE TABLE IF NOT EXISTS input_checkpoints (
                    source TEXT PRIMARY KEY, generation TEXT NOT NULL,
                    offset INTEGER NOT NULL, marker TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS source_health (
                    source TEXT PRIMARY KEY, last_input TEXT NOT NULL, last_event TEXT,
                    accepted INTEGER NOT NULL, malformed INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dead_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, reason TEXT NOT NULL,
                    raw TEXT NOT NULL, exported INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS dead_records_pending ON dead_records(exported, id);
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(events)")}
            if "archived" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
            alert_columns = {row["name"] for row in db.execute("PRAGMA table_info(alerts)")}
            if "evidence" not in alert_columns:
                db.execute("ALTER TABLE alerts ADD COLUMN evidence TEXT NOT NULL DEFAULT '{}'")
            db.execute("CREATE INDEX IF NOT EXISTS events_retention ON events(archived, ts)")

    def insert_event(self, db: sqlite3.Connection, event: Event) -> int:
        cursor = db.execute(
            "INSERT INTO events(ts, src_ip, user, host, doc) VALUES (?, ?, ?, ?, ?)",
            (iso_utc(event.timestamp), event.src_ip, event.user, event.host,
             event.model_dump_json(by_alias=True)),
        )
        return int(cursor.lastrowid)

    def counts(self) -> dict[str, int]:
        with self.connect() as db:
            return {
                "events": db.execute("SELECT count(*) FROM events").fetchone()[0],
                "alerts": db.execute("SELECT count(*) FROM alerts").fetchone()[0],
                "malformed": sum(row[0] for row in db.execute(
                    "SELECT value FROM counters WHERE key='malformed'"
                )),
            }
