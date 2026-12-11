from pathlib import Path

from tde.alert.evidence import evidence
from tde.config import load_config
from tde.detect import Detector
from tde.intel import Intel, feed_ages
from tde.parse import parse_line
from tde.schema import Event

ROOT = Path(__file__).resolve().parents[1]


def test_production_origin_geo_and_admin_agents(tmp_path):
    config = load_config(ROOT / "config.production.yaml")
    config.geoip_file = tmp_path / "networks.csv"
    config.geoip_file.write_text("network,country,asn\n198.51.100.0/24,AA,64512\n192.0.2.0/24,BB,64513\n")
    config.admin_agent_patterns = ["Mozilla/*"]
    detector = Detector(config)
    intel = Intel(config)
    for _ in range(5):
        normal = Event(source_type="auth", event_action="login", user="ordinary", outcome="success",
                       src_ip="198.51.100.1")
        intel.enrich(normal)
        assert "new-login-origin" not in {rule.id for rule in detector(normal)}
    changed = Event(source_type="auth", event_action="login", user="ordinary", outcome="success", src_ip="192.0.2.1")
    intel.enrich(changed)
    assert (changed.src_country, changed.src_asn) == ("BB", "64513")
    assert "new-login-origin" in {rule.id for rule in detector(changed)}
    event = Event(source_type="web", url="/admin/panel", user_agent="Fixture", src_ip="198.51.100.20")
    assert "unusual-admin-agent" in {rule.id for rule in detector(event)}
    assert feed_ages(config) == []


def test_production_audit_sudo_web_and_match_evidence():
    config = load_config(ROOT / "config.production.yaml")
    detector = Detector(config)
    audit = parse_line('type=SYSCALL msg=audit(1797000000.0:4): success=yes key="tde_ssh_keys"', "audit", config)
    assert [rule.id for rule in detector(audit)] == ["authorized-key-change"]
    sudo = parse_line("Dec 11 05:30:59 workstation sudo: demo : 3 incorrect password attempts ; COMMAND=/usr/bin/id",
                      "auth", config)
    for _ in range(5):
        detections = detector(sudo)
    issue = next(rule for rule in detections if rule.id == "sudo-failures")
    details = evidence(sudo, issue)
    assert details["threshold"] == 5 and details["fields"]["outcome"] == ["failure"]
    web = Event(source_type="web", host="web.example", http_status=503)
    for _ in range(20):
        detections = detector(web)
    assert "web-5xx" in {rule.id for rule in detections}
