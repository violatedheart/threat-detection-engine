import asyncio
from pathlib import Path

from tde.collect import Pipeline
from tde.config import Settings
from tde.investigate import Filters, daily_trends, list_alerts, stats
from tde.schema import Event

ROOT = Path(__file__).resolve().parents[1]


def test_dashboard_delta_partial_hour_and_entity_search(tmp_path):
    cfg = Settings(database=tmp_path / "dashboard.db", rules_dir=ROOT / "rules")

    async def collect():
        async with Pipeline(cfg) as pipeline:
            event = Event(source_type="web", host="Workstation-72", user="Fixture User",
                          src_ip="192.0.2.41", url="/<script>")
            await pipeline.submit((event, "auto"))
            return pipeline.store

    store = asyncio.run(collect())
    current = stats(store, Filters())
    assert current["delta_24h"] is None
    assert current["over_time"][-1]["partial"] is True
    for query in ("192.0.2.41", "fixture user", "workstation-72"):
        assert list_alerts(store, Filters(search=query, status="new"), 5, 0)["total"] == 1
    assert list_alerts(store, Filters(search="unrelated"), 5, 0)["total"] == 0
    assert sum(row["count"] for row in daily_trends(store, Filters(search="workstation"), 7)) == 1
