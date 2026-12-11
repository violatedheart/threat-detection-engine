import asyncio
import json
from pathlib import Path

from tde.collect import Pipeline, replay
from tde.collect.live import tail_file
from tde.config import Settings, Tail

ROOT = Path(__file__).resolve().parents[1]


def test_tail_rotation_and_partial_lines(tmp_path):
    path = tmp_path / "events.log"
    path.write_text('{"message":"one"}\n', encoding="utf-8")
    cfg = Settings(database=tmp_path / "live.db", rules_dir=ROOT / "rules")

    async def run():
        async with Pipeline(cfg) as pipeline:
            task = asyncio.create_task(tail_file(Tail(path=path, from_start=True), pipeline))

            async def wait_for(total):
                async with asyncio.timeout(5):
                    while pipeline.store.counts()["events"] < total:
                        if task.done():
                            task.result()
                        await asyncio.sleep(0.05)

            try:
                await wait_for(1)
                path.rename(tmp_path / "events.log.1")
                path.write_text('{"message":"two', encoding="utf-8")
                await asyncio.sleep(0.35)
                assert pipeline.store.counts()["events"] == 1
                with path.open("a", encoding="utf-8") as file:
                    file.write('"}\n')
                await wait_for(2)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        with pipeline.store.connect() as db:
            assert [json.loads(row["doc"])["message"] for row in db.execute(
                "SELECT doc FROM events ORDER BY id"
            )] == ["one", "two"]

    asyncio.run(run())


def test_oversized_replay_is_one_rejection(tmp_path):
    cfg = Settings(database=tmp_path / "logs.db", rules_dir=ROOT / "rules",
                   dead_letter=tmp_path / "bad.ndjson", max_line_bytes=1024)
    path = tmp_path / "events.log"
    path.write_text("x" * 3500 + '\n{"message":"next"}\n', encoding="utf-8")

    async def run():
        async with Pipeline(cfg) as pipeline:
            await replay(path, pipeline, 0)
        return pipeline.store.counts()

    assert asyncio.run(run()) == {"events": 1, "alerts": 0, "malformed": 1}
    assert len(cfg.dead_letter.read_text(encoding="utf-8").splitlines()) == 1
