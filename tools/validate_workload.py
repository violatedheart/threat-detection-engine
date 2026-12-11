"""Compare 24 hours of benign, real-format fixtures with the seed-42 trace."""

import asyncio
import json
import platform
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter, process_time

from tde.collect import Collected, Pipeline, replay
from tde.collect.synthetic import generate
from tde.config import load_config

ROOT = Path(__file__).resolve().parents[1]


def write_benign(path: Path) -> int:
    start = datetime(2026, 1, 15, tzinfo=UTC)
    lines = 0
    with path.open("w", encoding="utf-8") as output:
        for minute in range(24 * 60):
            moment = start + timedelta(minutes=minute)
            for client in range(9):
                status = 404 if minute % 39 == 0 and client == 2 else 200
                output.write(
                    f'192.168.88.{10 + client} - - [{moment:%d/%b/%Y:%H:%M:%S} +0000] '
                    f'"GET /{"favicon.ico" if status == 404 else "healthz"} HTTP/1.1" {status} 200 '
                    '"-" "Mozilla/5.0 (fixture browser)"\n'
                )
                lines += 1
            if minute % 15 == 0:
                output.write(f"{moment.isoformat()} local-gateway sshd[400]: Accepted publickey for operator "
                             "from 192.168.88.33 port 53900 ssh2\n")
                lines += 1
            if minute % 30 == 0:
                output.write(f"{moment.isoformat()} local-gateway sudo: operator : COMMAND=/usr/bin/id\n")
                lines += 1
    return lines


async def run_case(directory: Path, benign: bool) -> dict:
    label = "benign" if benign else "staged"
    config = load_config(ROOT / ("config.production.yaml" if benign else "config.yaml"))
    config.database = directory / f"{label}.db"
    config.dead_letter = directory / f"{label}.ndjson"
    config.secrets_file = None
    config.intel_daily_fetch = False
    config.enable_remote_intel = False
    source = directory / f"{label}.log"
    expected = write_benign(source) if benign else generate(source, 42)
    begin, begin_cpu = perf_counter(), process_time()
    async with Pipeline(config) as pipeline:
        if benign:
            with source.open(encoding="utf-8") as records:
                for record in records:
                    await pipeline.submit(Collected(record, "auto", host="fixture-web"))
        else:
            await replay(source, pipeline, 0)
    seconds, cpu_seconds = perf_counter() - begin, process_time() - begin_cpu
    counts = pipeline.store.counts()
    assert counts["events"] == expected
    with pipeline.store.connect() as db:
        by_rule = dict(db.execute("SELECT rule_id, count(*) FROM alerts GROUP BY rule_id"))
    return {"case": label, **counts, "seconds": round(seconds, 3),
            "events_sec": round(expected / seconds), "cpu_percent_one_core": round(100 * cpu_seconds / seconds, 1),
            "rules": by_rule}


async def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tde-validation-") as work:
        temporary = Path(work)
        results = [await run_case(temporary, True), await run_case(temporary, False)]
        config = load_config(ROOT / "config.yaml")
        config.database = temporary / "idle.sqlite3"
        async with Pipeline(config):
            begin_cpu, begin = process_time(), perf_counter()
            await asyncio.sleep(5)
            idle_cpu = 100 * (process_time() - begin_cpu) / (perf_counter() - begin)
    peak = None
    if platform.system() == "Linux":
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    print(json.dumps({
        "platform": platform.platform(), "python": platform.python_version(), "cases": results,
        "peak_rss_mib": round(peak, 1) if peak is not None else None, "idle_cpu_percent_one_core": round(idle_cpu, 2),
    }, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
