from datetime import timedelta

from tde.config import Notifications, Settings
from tde.notify import dispatch, queue_alert
from tde.schema import iso_utc, utc_now
from tde.store import Store


def test_outbox_learning_dedup_retry_and_throttle(tmp_path, monkeypatch):
    store = Store(tmp_path / "notify.db")
    store.initialize()
    cfg = Settings(learning_days=5, notifications=Notifications(telegram={"enabled": True, "max_per_hour": 1}))
    with store.connect() as db:
        db.execute("INSERT INTO metadata VALUES ('started_at', ?)", (iso_utc(utc_now()),))
        queue_alert(db, cfg, "a", "host-rule", "high", "ignored during learning")
        assert db.execute("SELECT count(*) FROM notification_outbox").fetchone()[0] == 0
        cfg.learning_days = 0
        queue_alert(db, cfg, "low", "host-rule", "medium", "below priority")
        queue_alert(db, cfg, "a", "host-rule", "high", "message A")
        queue_alert(db, cfg, "dup", "host-rule", "high", "duplicate")
        queue_alert(db, cfg, "b", "different-host", "critical", "message B")
        assert db.execute("SELECT count(*) FROM notification_outbox").fetchone()[0] == 2

    calls = []

    def send(_config, channel, message):
        calls.append((channel, message))
        if len(calls) == 1:
            raise TimeoutError

    monkeypatch.setattr("tde.notify.deliver", send)
    dispatch(store, cfg)
    with store.connect() as db:
        assert db.execute("SELECT attempts FROM notification_outbox WHERE alert_id='a'").fetchone()[0] == 1
    dispatch(store, cfg)
    dispatch(store, cfg)
    assert calls == [("telegram", "message A"), ("telegram", "message B")]


def test_daily_digest_sends_one_message(tmp_path, monkeypatch):
    store = Store(tmp_path / "digest.db")
    store.initialize()
    cfg = Settings(notifications=Notifications(webhook={"enabled": True, "daily_digest": True}))
    with store.connect() as db:
        queue_alert(db, cfg, "a", "topic A", "high", "example A")
        queue_alert(db, cfg, "b", "topic B", "critical", "example B")
        db.execute("UPDATE notification_outbox SET due=?", (iso_utc(utc_now() - timedelta(seconds=1)),))
    messages = []
    monkeypatch.setattr("tde.notify.deliver", lambda _cfg, _channel, message: messages.append(message))
    dispatch(store, cfg)
    assert len(messages) == 1 and "2 alert(s)" in messages[0] and "example B" in messages[0]
