import asyncio
from pathlib import Path

from tde.collect import Pipeline, replay
from tde.collect.synthetic import generate
from tde.config import load_config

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
        chain = db.execute("SELECT incident_id FROM alerts WHERE host='admin-critical' LIMIT 1").fetchone()[0]
        assert set(row[0] for row in db.execute("SELECT rule_id FROM alerts WHERE incident_id=?", (chain,))) == {
            "port-scan", "ssh-brute-force", "login-after-brute-force", "suspicious-powershell", "bad-contact",
        }
        assert db.execute("SELECT count(DISTINCT rule_id) FROM alerts").fetchone()[0] == 14
