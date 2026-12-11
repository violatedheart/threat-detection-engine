import asyncio
import json
from datetime import timedelta
from pathlib import Path

import pytest

from tde.collect import Pipeline
from tde.config import Settings
from tde.investigate import Filters, daily_trends, export_alerts
from tde.maintenance import maintain, restore
from tde.schema import Event, utc_now
from tde.store import Store

ROOT = Path(__file__).resolve().parents[1]


def test_retention_preserves_rollups_and_restores_consistent_backup(tmp_path):
    config = Settings(database=tmp_path / "real.db", rules_dir=ROOT / "rules", ingest_key="test-key-to-redact")
    now = utc_now()

    async def seed():
        async with Pipeline(config) as pipeline:
            for days, host in ((200, "archived-alert"), (50, "=nonformula"), (0, "present")):
                event = Event(**{"@timestamp": now - timedelta(days=days)}, source_type="web",
                              url="/<script>", src_ip=f"198.51.100.{days + 1}", host=host, raw="test raw")
                await pipeline.submit((event, "auto"))
            return pipeline.store

    store = asyncio.run(seed())
    result = maintain(store, config, now)
    assert store.counts()["alerts"] == 2
    with store.connect() as db:
        record, = db.execute("SELECT doc FROM events WHERE archived=1").fetchone()
        assert json.loads(record)["raw"] == ""
        assert db.execute("PRAGMA foreign_key_check").fetchone() is None
    assert sum(row["count"] for row in daily_trends(store, Filters(), 250)) == 3
    assert "'=nonformula" in export_alerts(store, Filters(hours=0), "csv", 10)
    snapshot = Path(result["backup"])
    assert "test-key-to-redact" not in (snapshot / "config.yaml").read_text()
    recovered = tmp_path / "restored.db"
    restore(snapshot, recovered)
    assert Store(recovered).counts()["alerts"] == 3
    with pytest.raises(FileExistsError):
        restore(snapshot, recovered)
