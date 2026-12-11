from datetime import UTC, datetime, timedelta
from os import utime
from pathlib import Path

from tde.config import Settings
from tde.detect import Detector
from tde.schema import Event

ROOT = Path(__file__).resolve().parents[1]
STAMP = datetime(2026, 12, 11, tzinfo=UTC)


def detect(detector, source, second=0, **kwargs):
    event = Event(**{"@timestamp": STAMP + timedelta(seconds=second)}, source_type=source, **kwargs)
    return {rule.id for rule in detector(event)}


def test_match_and_threshold():
    detector = Detector(Settings(rules_dir=ROOT / "rules"))
    assert "xss-traversal" in detect(detector, "web", url="/%3Cscript%3E")
    opts = {"event_action": "login", "outcome": "failure", "src_ip": "192.0.2.12", "user": "demo"}
    for i in range(4):
        assert "ssh-brute-force" not in detect(detector, "auth", i, **opts)
    assert "ssh-brute-force" in detect(detector, "auth", 60, **opts)
    assert "ssh-brute-force" not in detect(detector, "auth", 121, **opts)


def test_distinct():
    detector = Detector(Settings(rules_dir=ROOT / "rules"))
    opts = {"event_action": "connection", "src_ip": "192.0.2.20"}
    for _ in range(20):
        assert "port-scan" not in detect(detector, "network", dst_port=80, **opts)
    for port in range(100, 119):
        result = detect(detector, "network", dst_port=port, **opts)
    assert "port-scan" in result


def test_hot_reload_atomic(tmp_path):
    path = tmp_path / "original.yaml"
    rule = (ROOT / "rules/11-privileged-user.yaml").read_text()
    path.write_text(rule)
    detector = Detector(Settings(rules_dir=tmp_path))
    new = tmp_path / "new.yaml"
    corrected = rule.replace("id: privileged-user", "id: new-rule").encode("utf-8")
    new.write_bytes(b"broken: true\n".ljust(len(corrected)))
    before = new.stat()
    assert not detector.refresh()
    assert len(detector.rules) == 1

    new.write_bytes(corrected)
    utime(new, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = new.stat()
    assert (after.st_mtime_ns, after.st_size) == (before.st_mtime_ns, before.st_size)
    detector.next_check = 0
    assert detector.refresh()
    assert detect(detector, "auth", event_action="useradd") == {"privileged-user", "new-rule"}
