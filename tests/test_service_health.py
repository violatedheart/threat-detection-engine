import json
import plistlib
from pathlib import Path

from fastapi.testclient import TestClient

from tde.api import create_app
from tde.config import Settings
from tde.service import launch_agent, systemd_unit

ROOT = Path(__file__).resolve().parents[1]


def test_health_counts_ingestion(tmp_path):
    config = Settings(database=tmp_path / "health.db", rules_dir=ROOT / "rules",
                      dead_letter=tmp_path / "reject.ndjson", ingest_key="fixture")
    app = create_app(config)
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/healthz").json()["status"] == "alive"
        assert client.get("/readyz").json()["status"] == "ready"
        result = client.post("/api/ingest?source=json", content='{"message":"ok"}\ninvalid',
                             headers={"X-API-Key": "fixture", "Content-Type": "application/x-ndjson"})
        assert result.status_code == 202
        client.portal.call(app.state.pipeline.drain)
        data = client.get("/api/health").json()
        assert data["queue_depth"] == 0 and data["db_bytes"] > 0
        assert data["sources"][0]["parse_error_rate"] == 0.5
        assert data["sources"][0]["last_event"]


def test_background_templates_use_same_config_and_state(tmp_path):
    config, state = tmp_path / "my settings.yaml", tmp_path / "app state"
    unit = systemd_unit(config, state, "user")
    assert "ProtectSystem=strict" in unit and "NoNewPrivileges=yes" in unit
    assert json.dumps(str(config.resolve())) in unit and json.dumps(str(state.resolve())) in unit
    assert "User=tde" in systemd_unit(config, state, "system")
    agent = plistlib.loads(launch_agent(config, state))
    assert str(config) in agent["ProgramArguments"]
    assert str(state) in agent["ProgramArguments"]
