import asyncio
from datetime import timedelta
from pathlib import Path

from tde.alert import AlertManager
from tde.collect import Pipeline
from tde.config import Allowlist, RuleOverride, Settings, Suppression
from tde.detect import Detector
from tde.investigate import AlertPatch, patch_alert
from tde.schema import Event, utc_now
from tde.tuning import tune_report

ROOT = Path(__file__).resolve().parents[1]


def test_configuration_tunes_threshold_and_trusted_entities():
    cfg = Settings(rules_dir=ROOT / "rules", allowlist=Allowlist(
        networks=["192.0.2.0/24"], users=["Trusted"], hosts=["CI"],
        scheduled_jobs=[{"command": "/bin/backup *", "user": "maint"}],
    ), rule_overrides={"ssh-brute-force": RuleOverride(count=1)})
    policy = AlertManager(cfg)
    assert policy.allowed(Event(user="trusted"))
    assert policy.allowed(Event(host="ci"))
    assert policy.allowed(Event(src_ip="192.0.2.4"))
    assert policy.allowed(Event(user="maint", command_line="/bin/backup nightly"))
    assert not policy.allowed(Event(user="other", command_line="/bin/backup nightly"))
    detections = Detector(cfg)(Event(source_type="auth", event_action="login", outcome="failure",
                                      src_ip="198.51.100.43", user="test"))
    assert {rule.id for rule in detections} == {"ssh-brute-force"}


def test_false_positive_persists_suppression_and_counter(tmp_path):
    cfg = Settings(database=tmp_path / "state.db", rules_dir=ROOT / "rules", cooldown=0,
                   suppressions=[Suppression(rule_id="xss-traversal", field="src_ip", value="192.0.2.15",
                                             expires=utc_now().date() - timedelta(days=1))])

    async def run():
        async with Pipeline(cfg) as pipeline:
            event = Event(host="public-web", source_type="web", src_ip="192.0.2.15", url="/<script>")
            await pipeline.submit((event, "auto"))
            await pipeline.drain()
            with pipeline.store.connect() as db:
                alert_id = db.execute("SELECT id FROM alerts").fetchone()[0]
            patch_alert(pipeline.store, alert_id, AlertPatch(status="investigating"))
            record = patch_alert(pipeline.store, alert_id, AlertPatch(
                status="false_positive", suppress_similar=True, suppress_until=utc_now().date(),
            ))
            assert len(record["suppressions"]) == 1
        async with Pipeline(cfg) as pipeline:
            await pipeline.submit((event, "auto"))
            await pipeline.drain()
        return pipeline.store

    store = asyncio.run(run())
    assert store.counts() == {"events": 2, "alerts": 1, "malformed": 0}
    assert tune_report(store)["rules"][0]["false_positives"] == 1
    with store.connect() as db:
        assert db.execute("SELECT value FROM counters WHERE key='suppressed'").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM baselines").fetchone()[0] > 0
