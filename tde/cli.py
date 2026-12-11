"""Command line entry point."""

import argparse
import asyncio
import json
import logging
from getpass import getpass
from pathlib import Path

import uvicorn
import yaml

from tde.api import create_app
from tde.collect import Pipeline, bounded_lines, replay
from tde.collect.synthetic import generate
from tde.config import load_config
from tde.detect import Detector, load_rules
from tde.intel import Intel, update_feed
from tde.investigate import Filters, detail, export_alerts, report
from tde.logging_utils import configure_logging
from tde.maintenance import backup, maintain, restore
from tde.notify import CHANNELS, active_channels, deliver
from tde.parse import is_zeek_header, parse_line
from tde.schema import utc_now
from tde.security import password_hash
from tde.service import manage
from tde.store import Store
from tde.tuning import tune_report

SOURCES = "auto auth web endpoint network zeek wazuh json syslog journal audit".split()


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
    run.add_argument("--service", action="store_true")
    run.add_argument("--state-dir", type=Path)
    run.add_argument("--log-file", type=Path)
    service = commands.add_parser("service")
    service.add_argument("action", choices=["install", "uninstall"])
    service.add_argument("--scope", choices=["user", "system"], default="user")
    service.add_argument("--state-dir", type=Path)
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
    export.add_argument("--format", choices=["md", "json", "csv"], default="md")
    export.add_argument("--output", type=Path)
    export_all = commands.add_parser("export-alerts")
    export_all.add_argument("--format", choices=["md", "json", "csv"], default="csv")
    export_all.add_argument("--limit", type=int, default=1000, choices=range(1, 2501), metavar="1..2500")
    export_all.add_argument("--output", type=Path)
    commands.add_parser("backup")
    commands.add_parser("maintenance")
    recovery = commands.add_parser("restore")
    recovery.add_argument("snapshot", type=Path)
    recovery.add_argument("--to", type=Path, required=True)
    recovery.add_argument("--config-out", type=Path)
    commands.add_parser("tune-report")
    commands.add_parser("password-hash")
    notify_test = commands.add_parser("notify").add_subparsers(dest="action", required=True).add_parser("test")
    notify_test.add_argument("--channel", required=True, choices=CHANNELS)
    args = parser.parse_args()
    configure_logging(getattr(args, "log_file", None))
    try:
        config = load_config(args.config)
        if args.command == "replay":
            print(json.dumps(asyncio.run(_replay(args, config))))
        elif args.command == "run":
            config.host = args.host or config.host
            if args.service:
                config.auth.enabled = True
                config.retention.enabled = True
            port = args.port or config.port
            if not 1 <= port <= 65535:
                parser.error("--port must be between 1 and 65535")
            demo_path = None
            if args.state_dir:
                config.database = args.state_dir.resolve() / "tde.sqlite3"
                config.dead_letter = args.state_dir.resolve() / "dead-letter.ndjson"
            if args.demo:
                config.demo_mode = True
                config.auth.enabled = False
                config.rule_overrides = {}
                config.allowlist = []
                config.suppressions = []
                config.intel_dir = args.config.resolve().parent / "data" / "intel"
                anchor = utc_now()
                demo_dir = config.database.parent / anchor.strftime("demo-%Y%m%d-%H%M%S-%f")
                config.database = demo_dir / "tde.sqlite3"
                config.dead_letter = demo_dir / "dead-letter.ndjson"
                config.tails = []
                config.journal.enabled = False
                config.journal.fallback_auth = False
                config.syslog_port = 0
                config.enable_remote_intel = False
                config.intel_daily_fetch = False
                for _, channel in active_channels(config):
                    channel.enabled = False
                demo_path = demo_dir / "demo.ndjson"
                generate(demo_path, args.seed, anchor)
                print(f"Demo data and investigation state: {demo_dir}", flush=True)
            uvicorn.run(create_app(config, demo_path, args.speed), host=config.host, port=port, workers=1,
                        timeout_graceful_shutdown=8, limit_concurrency=64, access_log=False)
        elif args.command == "generate-data":
            print(f"Generated {generate(args.output, args.seed)} records at {args.output}")
        elif args.command == "password-hash":
            first, second = getpass("Dashboard password: "), getpass("Confirm password: ")
            if first != second:
                raise ValueError("passwords do not match")
            print(password_hash(first))
        elif args.command == "tune-report":
            store = Store(config.database)
            store.initialize()
            print(json.dumps(tune_report(store), indent=2))
        elif args.command == "notify":
            if args.channel not in dict(active_channels(config)):
                raise ValueError("enable the requested notification channel in config first")
            try:
                deliver(config, args.channel, "Threat Detection Engine test · HIGH 75/100\n"
                        f"{config.notifications.dashboard_url}")
            except Exception as exc:
                raise RuntimeError(f"notification test failed ({type(exc).__name__})") from None
            print(f"Test notification delivered through {args.channel}")
        elif args.command == "service":
            manage(args.action, args.config, args.state_dir, args.scope)
        elif args.command == "restore":
            restore(args.snapshot, args.to, args.config_out)
            print(f"Restored backup into {args.to}")
        elif args.command in {"backup", "maintenance"}:
            store = Store(config.database)
            store.initialize()
            print(backup(store, config) if args.command == "backup" else json.dumps(maintain(store, config)))
        elif args.command == "intel":
            print(f"Loaded {update_feed(config, args.fetch)} distinct indicators")
        elif args.command in {"export", "export-alerts"}:
            store = Store(config.database)
            store.initialize()
            if args.command == "export":
                alert = detail(store, args.alert_id)
                if alert is None:
                    raise ValueError("unknown alert ID")
                contents = report(store, alert, args.format)
            else:
                contents = export_alerts(store, Filters(hours=0), args.format, args.limit)
            if args.output:
                with args.output.open("x", encoding="utf-8") as file:
                    file.write(contents)
            else:
                print(contents, end="")
        elif args.action == "test":
            return _test_rules(args, config)
        else:
            active = load_rules(config.rules_dir, config.rule_overrides)
            if args.action == "validate":
                print(f"Validated {len(active)} rules")
            else:
                for rule in active:
                    print(rule.id, rule.type, rule.severity, rule.title, sep="\t")
    except (ValueError, OSError, RuntimeError, yaml.YAMLError) as exc:
        if getattr(args, "log_file", None):
            logging.getLogger("tde").error("command_failed", extra={"reason": type(exc).__name__})
        parser.exit(1, f"tde: {exc}\n")
    return 0
