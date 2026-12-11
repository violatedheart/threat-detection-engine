from pathlib import Path

from fastapi.testclient import TestClient

from tde.api import create_app
from tde.config import Settings

ROOT = Path(__file__).resolve().parents[1]


def test_api_investigation(tmp_path):
    config = Settings(
        database=tmp_path / "events.db", dead_letter=tmp_path / "rejected.jsonl",
        rules_dir=ROOT / "rules", intel_dir=ROOT / "data/intel", ingest_key="unit-test-only",
    )
    app = create_app(config)
    with TestClient(app, base_url="http://localhost") as client:
        raw = {"source_type": "web", "src_ip": "192.0.2.24", "url": "/<script>",
               "host": "web", "event_action": "request"}
        assert client.post("/api/ingest", json=raw).status_code == 401
        assert client.post("/api/ingest", json=raw, headers={
            "X-API-Key": "unit-test-only", "Origin": "https://unrelated.example",
        }).status_code == 403
        assert client.post("/api/ingest", json=raw, headers={"X-API-Key": "unit-test-only"}).status_code == 202
        client.portal.call(app.state.pipeline.drain)
        response = client.get("/api/alerts?severity=medium&hours=24")
        assert response.status_code == 200
        alert, = response.json()["items"]
        path = f"/api/alerts/{alert['id']}"
        assert client.get(path + "/timeline").json()["items"][0]["data"]["url"] == "/<script>"
        assert client.patch(path, json={"status": "resolved"}).status_code == 409
        result = client.patch(path, json={
            "status": "investigating", "note": "<img src=x>",
            "action": {"type": "block_ip", "ip": "192.0.2.24"},
        })
        assert result.status_code == 200
        body = result.json()
        assert body["notes"][0]["body"] == "<img src=x>"
        assert body["actions"][0]["ip"] == "192.0.2.24"
        assert body["status_history"][0]["status"] == "investigating"
        assert client.get(path + "/report?format=json").json()["alert"]["status"] == "investigating"
        markdown = client.get(path + "/report?format=md").text
        assert markdown.startswith("# Threat Detection Engine")
        assert "## Timeline" in markdown
        assert "&lt;img src=x&gt;" in markdown
        assert client.get("/api/stats?status=investigating").json()["total_alerts"] == 1
        assert sum(rule["enabled"] for rule in client.get("/api/rules").json()) == 14
        assert client.get("/metrics").status_code == 404
        assert client.get("/").status_code == 200
        assert client.get("/").headers["content-security-policy"].startswith("default-src 'self'")
