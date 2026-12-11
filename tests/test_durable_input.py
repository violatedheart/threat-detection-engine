import asyncio
import json
from pathlib import Path

from tde.collect import Pipeline
from tde.collect.live import tail_file
from tde.config import Settings, Tail
from tde.parse import parse_line

RULES = Path(__file__).resolve().parents[1] / "rules"


def line(message: str) -> bytes:
    return (json.dumps({"message": message}) + "\n").encode()


async def consume(config: Settings, tail: Tail, expected: int, malformed: int = 0) -> list[str]:
    async with Pipeline(config) as pipeline:
        task = asyncio.create_task(tail_file(tail, pipeline))
        try:
            async with asyncio.timeout(5):
                while (counts := pipeline.store.counts())["events"] < expected or counts["malformed"] < malformed:
                    if task.done():
                        task.result()
                    await asyncio.sleep(0.025)
            await pipeline.drain()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    with pipeline.store.connect() as db:
        return [json.loads(row["doc"])["message"] for row in db.execute("SELECT doc FROM events ORDER BY id")]


def test_restart_resumes_rotated_file_and_then_current_file(tmp_path):
    log = tmp_path / "input.log"
    log.write_bytes(line("initial"))
    cfg = Settings(database=tmp_path / "data.db", dead_letter=tmp_path / "bad.ndjson", rules_dir=RULES)
    tail = Tail(path=log, source="json", from_start=True)
    assert asyncio.run(consume(cfg, tail, 1)) == ["initial"]
    with log.open("ab") as stream:
        stream.write(line("old generation while down"))
    log.rename(tmp_path / "input.log.1")
    log.write_bytes(line("replacement"))
    assert asyncio.run(consume(cfg, tail, 3)) == ["initial", "old generation while down", "replacement"]
    log.write_bytes(line("copy-truncated replacement even though this is longer"))
    assert asyncio.run(consume(cfg, tail, 4)) == [
        "initial", "old generation while down", "replacement",
        "copy-truncated replacement even though this is longer",
    ]


def test_binary_odd_lines_advance_durable_checkpoint(tmp_path):
    log = tmp_path / "auth.log"
    log.write_bytes(
        b'Dec 11 10:10:00 router sshd[123]: Failed publickey for invalid user demo from '
        b'2001:db8::9 port 2222 ssh2\n'
        b'Dec 11 10:10:01 router sudo: caf\xff : TTY=pts/0 ; COMMAND=/usr/bin/id\n'
        b'odd line without a syslog header\n'
    )
    cfg = Settings(database=tmp_path / "data.db", dead_letter=tmp_path / "bad.ndjson", rules_dir=RULES)
    tail = Tail(path=log, source="auth", from_start=True)
    messages = asyncio.run(consume(cfg, tail, 2, 1))
    assert "2001:db8::9" in messages[0]
    assert "caf\ufffd" in messages[1]
    with log.open("ab") as stream:
        stream.write(b'Dec 11 10:10:02 router sshd[124]: Started working\n')
    assert len(asyncio.run(consume(cfg, tail, 3, 1))) == 3
    record, = cfg.dead_letter.read_text().splitlines()
    assert json.loads(record)["raw"] == "odd line without a syslog header"


def test_journal_normalizes_authentication_and_binary_message():
    raw = json.dumps({
        "__CURSOR": "s=fixture", "__REALTIME_TIMESTAMP": "1797000000000000",
        "_HOSTNAME": "server", "SYSLOG_IDENTIFIER": "sshd",
        "MESSAGE": list(b"Accepted publickey for demo from 2001:db8::1 port 38291 ssh2"),
    })
    event = parse_line(raw, "journal", Settings())
    assert (event.host, event.user, event.outcome, event.src_ip) == ("server", "demo", "success", "2001:db8::1")
