from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tde.config import Settings
from tde.correlate import assign_incident
from tde.detect import Detector
from tde.schema import Event
from tde.store import Store

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 12, 11, 3, tzinfo=UTC)


def event_at(seconds, **fields):
    return Event(**{"@timestamp": START + timedelta(seconds=seconds)}, **fields)


def test_sequence_needs_same_user_and_consumes_failures():
    detector = Detector(Settings(rules_dir=ROOT / "rules"))
    source = {"source_type": "auth", "event_action": "login", "src_ip": "192.0.2.2"}
    for second in range(5):
        detector(event_at(second, user="demo", outcome="failure", **source))
    for second, user, expected in ((5, "other", False), (6, "demo", True), (7, "demo", False)):
        ids = {rule.id for rule in detector(event_at(second, user=user, outcome="success", **source))}
        assert ("login-after-brute-force" in ids) == expected


def test_incident_bridge_and_expiration(tmp_path):
    store = Store(tmp_path / "events.db")
    store.initialize()
    with store.connect() as db:
        a, _ = assign_incident(db, event_at(0, src_ip="192.0.2.1"), 15)
        b, _ = assign_incident(db, event_at(1, host="pc", user="demo"), 15)
        assert a != b
        c, _ = assign_incident(db, event_at(2, host="pc", user="demo", src_ip="192.0.2.1"), 15)
        assert c == a
        assert db.execute("SELECT count(*) FROM incidents").fetchone()[0] == 1
        d, _ = assign_incident(db, event_at(18, host="pc", user="demo"), 15)
        assert d != a
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


@pytest.mark.parametrize("shared_ip", ["192.168.1.45", "fd00::45", "::ffff:192.168.1.45"])
def test_local_source_ip_needs_matching_host(tmp_path, shared_ip):
    store = Store(tmp_path / "events.db")
    store.initialize()
    with store.connect() as db:
        first, _ = assign_incident(db, event_at(0, src_ip=shared_ip, host="admin-critical"), 15)
        same_host, _ = assign_incident(
            db, event_at(1, src_ip=shared_ip, host="admin-critical", user="operator"), 15,
        )
        different_host, _ = assign_incident(
            db, event_at(2, src_ip=shared_ip, host="lab-128", user="operator"), 15,
        )
        no_host, _ = assign_incident(db, event_at(3, src_ip=shared_ip), 15)
        assert same_host == first
        assert len({first, different_host, no_host}) == 3


def test_behavior_three_analytics():
    detector = Detector(Settings(rules_dir=ROOT / "rules", baseline_hours={"admin": [8, 18]}))
    login = event_at(0, user="admin", source_type="auth", event_action="login", outcome="success")
    assert "off-hours" in {rule.id for rule in detector(login)}
    for minute in range(13):
        detector(event_at(minute * 60, host="rate-test"))
    for second in (721, 722, 723):
        rate = detector(event_at(second, host="rate-test"))
    assert "rate-anomaly" in {rule.id for rule in rate}

    for i in range(6):
        beacon = detector(event_at(900 + i * 20, source_type="network", event_action="connection",
                                   src_ip="192.0.2.29", dst_ip="10.0.0.29", dst_port=443))
    assert "beaconing" in {rule.id for rule in beacon}
