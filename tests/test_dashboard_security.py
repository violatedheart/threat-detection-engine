from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tde.api import create_app
from tde.config import Authentication, Settings
from tde.security import password_hash, validate_bind

ROOT = Path(__file__).resolve().parents[1]


def test_authenticated_dashboard_csrf_rate_and_audit(tmp_path, monkeypatch):
    password = "test-only analyst phrase"
    monkeypatch.setenv("TDE_DASHBOARD_PASSWORD_HASH", password_hash(password))
    cfg = Settings(database=tmp_path / "login.db", rules_dir=ROOT / "rules", ingest_key="test-only",
                   auth=Authentication(enabled=True, attempts_per_minute=2))
    app = create_app(cfg)
    with TestClient(app, base_url="http://localhost") as client:
        assert client.get("/", follow_redirects=False).headers["location"] == "/login"
        assert client.get("/api/alerts").status_code == 401
        assert client.get("/readyz").status_code == 200
        body = {"username": "analyst", "password": password}
        assert client.post("/api/login", json={**body, "password": "bad"}).status_code == 401
        signed = client.post("/api/login", json=body)
        assert signed.status_code == 200
        assert "HttpOnly" in signed.headers["Set-Cookie"] and "SameSite=strict" in signed.headers["Set-Cookie"]
        assert signed.headers["X-Frame-Options"] == "DENY"
        assert client.post("/api/login", json=body).status_code == 429
        assert client.post("/api/ingest", json={"source_type": "web", "url": "/<script>",
                                               "src_ip": "192.0.2.22"},
                           headers={"X-API-Key": "test-only"}).status_code == 202
        client.portal.call(app.state.pipeline.drain)
        alert_id = client.get("/api/alerts").json()["items"][0]["id"]
        assert client.patch(f"/api/alerts/{alert_id}", json={"status": "investigating"}).status_code == 403
        csrf = {"X-CSRF-Token": client.get("/api/session").json()["csrf"]}
        assert client.patch(f"/api/alerts/{alert_id}", json={"status": "investigating"}, headers=csrf).status_code == 200
        assert client.post("/api/logout", headers=csrf).status_code == 200
        assert client.get("/api/alerts").status_code == 401
    with app.state.pipeline.store.connect() as db:
        assert tuple(db.execute("SELECT actor, operation FROM analyst_audit").fetchone()) == ("analyst", "status_change")


def test_remote_bind_requires_explicit_flag_and_auth():
    with pytest.raises(ValueError, match="allow_remote"):
        validate_bind(Settings(host="0.0.0.0"))
    with pytest.raises(ValueError, match="requires login"):
        validate_bind(Settings(host="0.0.0.0", allow_remote=True))
    validate_bind(Settings(host="0.0.0.0", allow_remote=True, auth=Authentication(enabled=True)))
