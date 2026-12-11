import asyncio
from pathlib import Path

from tde.collect import Pipeline, replay
from tde.config import load_config
from tde.investigate import detail, timeline
from tests.fixtures import write_intel
from tests.trace import generate

ROOT = Path(__file__).resolve().parents[1]


def test_generate_ingest_and_correlate(tmp_path):
    sample = tmp_path / "seed42.ndjson"
    assert generate(sample, 42) == 18_600
    copy = tmp_path / "copy.ndjson"
    generate(copy, 42)
    assert sample.read_bytes() == copy.read_bytes()
    config = load_config(ROOT / "config.yaml")
    config.database = tmp_path / "demo.db"
    config.dead_letter = tmp_path / "dead.ndjson"
    config.intel_dir = write_intel(tmp_path / "intel")
    config.assets = {"edge-critical": 95, "admin-critical": 95}
    config.baseline_hours = {"admin": [8, 18]}

    async def run():
        async with Pipeline(config) as pipeline:
            assert await replay(sample, pipeline, 0) == 18_600
        return pipeline.store

    store = asyncio.run(run())
    counts = store.counts()
    assert counts["events"] == 18_600
    assert 135 <= counts["alerts"] <= 149
    assert counts["malformed"] == 0
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM alerts WHERE priority IN ('critical', 'high')").fetchone()[0] in range(20, 28)
        assert set(row[0] for row in db.execute("SELECT DISTINCT category FROM alerts")) == {
            "malware", "brute_force", "web_attack", "reconnaissance", "other",
        }
        anchor = db.execute("""
            SELECT id, incident_id FROM alerts WHERE host='admin-critical' AND rule_id='login-after-brute-force'
        """).fetchone()
        members = db.execute(
            "SELECT rule_id, host FROM alerts WHERE incident_id=? ORDER BY ts", (anchor["incident_id"],)
        ).fetchall()
        assert [tuple(row) for row in members] == [
            (rule, "admin-critical") for rule in (
                "port-scan", "ssh-brute-force", "login-after-brute-force", "suspicious-powershell", "bad-contact",
            )
        ]
        later = db.execute("""
            SELECT incident_id, score FROM alerts WHERE host='lab-128' AND rule_id='suspicious-powershell'
        """).fetchone()
        assert later["incident_id"] != anchor["incident_id"]
        assert later["score"] == 45
        assert db.execute("SELECT count(DISTINCT rule_id) FROM alerts").fetchone()[0] == 14
    history = timeline(store, detail(store, anchor["id"]))
    assert {item["data"]["rule_id"] for item in history["items"] if item["kind"] == "alert"} == {
        "port-scan", "ssh-brute-force", "suspicious-powershell", "bad-contact",
    }
    assert all(item["data"].get("host") != "lab-128" for item in history["items"])
