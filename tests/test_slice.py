import asyncio
from datetime import UTC, datetime
from pathlib import Path

from tde.collect import Pipeline, replay
from tde.config import Settings
from tde.parse import parse_line

ROOT = Path(__file__).resolve().parents[1]


def test_auth_normalization():
    event = parse_line(
        "Dec 31 23:59:00 edge sshd[6]: Failed password for invalid user demo "
        "from 192.0.2.1 port 49152 ssh2",
        "auth", Settings(), datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert (event.event_action, event.outcome, event.user, event.src_ip) == (
        "login", "failure", "demo", "192.0.2.1",
    )
    assert event.document()["@timestamp"] == "2025-12-31T23:59:00.000Z"


def test_replay(tmp_path):
    config = Settings(
        database=tmp_path / "events.db", dead_letter=tmp_path / "rejected.ndjson",
        rules_dir=ROOT / "rules",
    )
    auth = tmp_path / "auth.log"
    auth.write_text(
        "Dec 11 10:10:00 edge sshd[848]: Failed password for invalid user demo from 192.0.2.88 port 42351 ssh2\n"
        "Dec 11 10:10:01 edge useradd[850]: new user: name=demo, UID=1011, GID=1011, home=/home/demo\n"
        "invalid example record\n",
        encoding="utf-8",
    )

    async def run():
        async with Pipeline(config) as pipeline:
            await replay(auth, pipeline, 0, "auth")
        return pipeline.store.counts()

    assert asyncio.run(run()) == {"events": 2, "alerts": 1, "malformed": 1}
    assert "invalid example record" in config.dead_letter.read_text()
