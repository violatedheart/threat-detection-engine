import asyncio
from pathlib import Path

from tde.collect import Pipeline
from tde.config import Settings

ROOT = Path(__file__).resolve().parents[1]


def test_new_rule_produces_alert_in_running_pipeline(tmp_path):
    source = ROOT / "rules/11-privileged-user.yaml"
    rules = tmp_path / "rules"
    rules.mkdir()
    starter = source.read_text(encoding="utf-8")
    (rules / "starter.yaml").write_text(starter, encoding="utf-8")
    config = Settings(database=tmp_path / "live.db", rules_dir=rules)
    record = '{"source_type":"auth","host":"test","event_action":"useradd","user":"demo"}'

    async def run():
        async with Pipeline(config) as pipeline:
            await pipeline.submit((record, "auto"))
            await pipeline.drain()
            assert pipeline.store.counts()["alerts"] == 1
            (rules / "added.yaml").write_text(
                starter.replace("id: privileged-user", "id: new-identity-detection"),
                encoding="utf-8",
            )
            async with asyncio.timeout(5):
                while len(pipeline.detector.rules) < 2:
                    await asyncio.sleep(0.05)
            await pipeline.submit((record, "auto"))
            await pipeline.drain()
            with pipeline.store.connect() as db:
                assert {row["rule_id"]: row["occurrences"] for row in db.execute(
                    "SELECT rule_id, occurrences FROM alerts"
                )} == {"privileged-user": 2, "new-identity-detection": 1}

    asyncio.run(run())
