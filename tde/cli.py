"""Command line entry point."""

import argparse
import asyncio
import json
from pathlib import Path

import uvicorn
import yaml

from tde.api import create_app
from tde.collect import Pipeline, bounded_lines, replay
from tde.collect.synthetic import generate
from tde.config import load_config
from tde.detect import Detector, load_rules
from tde.intel import Intel, update_feed
from tde.investigate import detail, report
from tde.logging_utils import configure_logging
from tde.parse import is_zeek_header, parse_line
from tde.schema import utc_now
from tde.store import Store

SOURCES = "auto auth web endpoint network zeek wazuh json syslog".split()


async def _replay(args, config) -> dict:
    async with Pipeline(config) as pipeline:
        await replay(args.file, pipeline, args.speed, args.source)
    return pipeline.store.counts()


def _test_rules(args, config) -> int:
    detector, intel = Detector(config), Intel(config)
    if args.rule_id and args.rule_id not in {rule.id for rule in detector.rules}:
        raise ValueError(f"unknown rule ID: {args.rule_id}")
    matches, malformed = 0, 0
    with args.file.open("rb") as file:
        for number, raw in enumerate(bounded_lines(file, config.max_line_bytes), 1):
            if is_zeek_header(raw, args.source, config):
                continue
            try:
                event = parse_line(raw, args.source, config)
            except (ValueError, RecursionError, OverflowError):
                malformed += 1
                continue
            intel.enrich(event)
            for rule in detector(event):
                if args.rule_id in (None, rule.id):
                    print(json.dumps({"line": number, "rule_id": rule.id, "title": rule.title}))
                    matches += 1
    print(f"{matches} matches, {malformed} malformed records")
    return int(bool(args.rule_id and not matches))


def playback_speed(value: str) -> float:
    try:
        speed = float(value.lower().removesuffix("x"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("speed must be a number") from exc
    if not 0 <= speed < float("inf"):
        raise argparse.ArgumentTypeError("speed must be finite and nonnegative")
    return speed


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m tde")
    parser.add_argument("--config", type=Path, default=Path("config.yaml"))
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--host")
    run.add_argument("--port", type=int)
    run.add_argument("--demo", action="store_true")
    run.add_argument("--speed", type=playback_speed, default=2400)
    run.add_argument("--seed", type=int, default=42)
    generator = commands.add_parser("generate-data")
    generator.add_argument("--seed", type=int, default=42)
    generator.add_argument("--output", type=Path, default=Path("data/samples/demo.ndjson"))
    play = commands.add_parser("replay")
    play.add_argument("file", type=Path)
    play.add_argument("--speed", type=playback_speed, default=0)
    play.add_argument("--source", default="auto", choices=SOURCES)
    rules = commands.add_parser("rules").add_subparsers(dest="action", required=True)
    rules.add_parser("list")
    rules.add_parser("validate")
    rule_test = rules.add_parser("test")
    rule_test.add_argument("file", type=Path)
    rule_test.add_argument("--rule-id")
    rule_test.add_argument("--source", default="auto", choices=SOURCES)
    update = commands.add_parser("intel").add_subparsers(dest="action", required=True).add_parser("update")
    update.add_argument("--fetch", action="store_true")
    export = commands.add_parser("export")
    export.add_argument("alert_id")
    export.add_argument("--format", choices=["md", "json"], default="md")
    export.add_argument("--output", type=Path)
    args = parser.parse_args()
    configure_logging()
    try:
        config = load_config(args.config)
        if args.command == "replay":
            print(json.dumps(asyncio.run(_replay(args, config))))
        elif args.command == "run":
            config.host = args.host or config.host
            port = args.port or config.port
            if not 1 <= port <= 65535:
                parser.error("--port must be between 1 and 65535")
            demo_path = None
            if args.demo:
                anchor = utc_now()
                demo_dir = config.database.parent / anchor.strftime("demo-%Y%m%d-%H%M%S-%f")
                config.database = demo_dir / "tde.sqlite3"
                config.dead_letter = demo_dir / "dead-letter.ndjson"
                config.tails = []
                config.syslog_port = 0
                config.enable_remote_intel = False
                demo_path = demo_dir / "demo.ndjson"
                generate(demo_path, args.seed, anchor)
                print(f"Demo data and investigation state: {demo_dir}", flush=True)
            uvicorn.run(create_app(config, demo_path, args.speed), host=config.host, port=port, workers=1,
                        timeout_graceful_shutdown=4, limit_concurrency=64)
        elif args.command == "generate-data":
            print(f"Generated {generate(args.output, args.seed)} records at {args.output}")
        elif args.command == "intel":
            print(f"Loaded {update_feed(config, args.fetch)} distinct indicators")
        elif args.command == "export":
            store = Store(config.database)
            store.initialize()
            alert = detail(store, args.alert_id)
            if alert is None:
                raise ValueError("unknown alert ID")
            contents = report(store, alert, args.format)
            if args.output:
                with args.output.open("x", encoding="utf-8") as file:
                    file.write(contents)
            else:
                print(contents, end="")
        elif args.action == "test":
            return _test_rules(args, config)
        else:
            active = load_rules(config.rules_dir)
            if args.action == "validate":
                print(f"Validated {len(active)} rules")
            else:
                for rule in active:
                    print(rule.id, rule.type, rule.severity, rule.title, sep="\t")
    except (ValueError, OSError, RuntimeError, yaml.YAMLError) as exc:
        parser.exit(1, f"tde: {exc}\n")
    return 0
