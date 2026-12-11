import asyncio
import json
from pathlib import Path

from tde.collect import Pipeline
from tde.config import Settings
from tde.detect import load_rules
from tde.intel import Intel
from tde.schema import Event
from tde.score import priority, score_alert
from tests.fixtures import write_intel

ROOT = Path(__file__).resolve().parents[1]


def test_local_intel_and_score(tmp_path):
    config = Settings(intel_dir=write_intel(tmp_path / "intel"))
    event = Event(src_ip="203.0.113.250", dst_domain="RENDEZVOUS.example.",
                  url="https://payload.example/fixture#ignored", file_hash="A" * 64)
    Intel(config).enrich(event)
    assert {hit.field for hit in event.intel} == {"src_ip", "dst_domain", "url", "file_hash"}
    assert max(hit.reputation for hit in event.intel) == 92
    rule = next(rule for rule in load_rules(ROOT / "rules") if rule.id == "ssh-brute-force")
    score, factors = score_alert(event, rule, config, 2)
    assert score == round(sum(factors.values()))
    assert factors["correlation"] == 6
    assert [priority(x) for x in (44, 45, 68, 85)] == ["low", "medium", "high", "critical"]


def test_alert_dedup_and_allowlist(tmp_path):
    config = Settings(
        database=tmp_path / "state.db", rules_dir=ROOT / "rules", allowlist=["192.0.2.0/25"],
    )

    async def run():
        async with Pipeline(config) as pipeline:
            for index, ip in enumerate(["192.0.2.200", "192.0.2.200", "192.0.2.3"]):
                doc = {"@timestamp": f"2026-12-11T10:00:0{index}Z", "src_ip": ip,
                       "host": "test", "user": "demo", "event_action": "useradd",
                       "source_type": "auth"}
                await pipeline.submit((json.dumps(doc), "auto"))
        with pipeline.store.connect() as db:
            return db.execute("SELECT src_ip, occurrences, status FROM alerts").fetchall(), pipeline.store.counts()

    rows, counts = asyncio.run(run())
    assert counts == {"events": 3, "alerts": 1, "malformed": 0}
    assert tuple(rows[0]) == ("192.0.2.200", 2, "new")
