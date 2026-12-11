"""Generate repeatable, fictional telemetry for demonstrations and tests."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random

from tde.schema import iso_utc

FIXED_END = datetime(2026, 1, 15, 23, 55, tzinfo=UTC)
DEMO_EVENTS = 18_600
FAKE_HASH = "a" * 64


def generate(path: Path, seed: int = 42, end: datetime = FIXED_END) -> int:
    """Render one 24-hour lab trace. Only the demo startup supplies a live anchor."""
    random = Random(seed)
    start = end - timedelta(hours=23, minutes=48)
    trace: list[tuple[datetime, dict]] = []
    scenarios = [
        *["brute"] * 50, *["spray"] * 6, *["powershell"] * 8, *["hash"] * 10,
        *["contact"] * 8, *["beacon"] * 7, *["sqli"] * 11, *["xss"] * 14,
        *["ports"] * 6, *["flood"] * 5, *["scanner"] * 5, "chain",
    ]
    random.shuffle(scenarios)

    def put(stamp: datetime, event: dict) -> None:
        trace.append((stamp, {"@timestamp": iso_utc(stamp), **event}))

    for index, kind in enumerate(scenarios):
        stamp = start + timedelta(seconds=900 + index * 640)
        ip = f"198.51.100.{index + 1}"
        host = f"lab-{index + 1:03}"
        user = "lab.operator"
        if kind == "chain":
            host = "admin-critical"
        elif kind == "brute" and not any(record[1].get("host") == "edge-critical" for record in trace):
            host = "edge-critical"

        def emit(offset: int, source: str, action: str,
                 *, anchor=stamp, target=host, origin=ip, **fields) -> None:
            put(anchor + timedelta(seconds=offset), {
                "host": target, "source_type": source, "event_action": action,
                "src_ip": origin, "message": f"Synthetic {action.replace('_', ' ')}", **fields,
            })

        if kind in {"ports", "chain"}:
            for port in range(20):
                emit(port, "network", "connection", dst_ip="10.0.0.25", dst_port=2200 + port)
        if kind in {"brute", "spray", "chain"}:
            for number in range(8 if kind == "spray" else 5):
                emit(35 + number, "auth", "login", event_category="authentication",
                     outcome="failure", user=f"test-user-{number}" if kind == "spray" else user)
        if kind == "chain":
            emit(52, "auth", "login", event_category="authentication", outcome="success", user=user)
        if kind in {"powershell", "chain"}:
            emit(64, "endpoint", "process_create", user=user, process_name="powershell.exe",
                 command_line="powershell.exe -enc [inert-test-marker]", src_ip="192.168.1.45")
        if kind == "hash":
            emit(1, "endpoint", "file_create", user=user, file_hash=FAKE_HASH)
        if kind in {"contact", "chain"}:
            emit(79, "network", "connection", user=user, dst_ip="203.0.113.250", dst_port=443,
                 src_ip="192.168.1.45" if kind == "chain" else ip)
        if kind == "beacon":
            for number in range(6):
                emit(number * 17, "network", "connection", dst_ip="172.16.5.10", dst_port=443)
        if kind == "sqli":
            emit(1, "web", "request", url="/search?q=UNION%20SELECT%20synthetic", http_status=400)
        if kind == "xss":
            emit(1, "web", "request", url="/search?q=<script>synthetic</script>", http_status=400)
        if kind == "flood":
            for number in range(30):
                emit(number, "web", "request", url=f"/fixture/{number}", http_status=404)
        if kind == "scanner":
            emit(1, "web", "request", url="/fixture", http_status=404, user_agent="Synthetic Nikto")

    off_hours = end.replace(hour=3, minute=0, second=0, microsecond=0)
    if off_hours >= end:
        off_hours -= timedelta(days=1)
    if off_hours < start:
        off_hours = end - timedelta(minutes=30)
    put(off_hours, {"host": "privileged-lab", "source_type": "auth", "event_action": "login",
                    "outcome": "success", "user": "admin", "src_ip": "192.0.2.50"})
    for minute in range(13):
        put(start + timedelta(hours=2, minutes=minute), {"host": "rate-lab", "message": "Heartbeat"})
    for index in range(9):
        put(start + timedelta(hours=2, minutes=13, seconds=index),
            {"host": "rate-lab", "message": "Synthetic rate spike"})
    put(start + timedelta(hours=3, seconds=180), {
        "source_type": "auth", "event_action": "useradd", "host": "identity-lab", "user": "new-operator",
        "src_ip": "192.0.2.9",
    })

    remaining = DEMO_EVENTS - len(trace)
    span = (end - start).total_seconds() - 45
    for index in range(remaining):
        stamp = start + timedelta(seconds=span * index / remaining)
        source = index % 7
        client = f"10.0.0.{10 + (index % 80)}"
        benign = [
            {"source_type": "web", "event_action": "request", "url": "/health",
             "http_status": 200, "user_agent": "Synthetic browser"},
            {"source_type": "endpoint", "event_action": "process_create", "process_name": "notepad.exe"},
            {"source_type": "auth", "event_action": "login", "outcome": "success", "user": "service"},
            {"source_type": "network", "event_action": "connection", "dst_ip": "172.16.5.10",
             "dst_port": 443},
            {"source_type": "generic", "event_action": "service_status"},
        ]
        put(stamp, {"host": f"baseline-{source + 1}", "src_ip": client,
                    "message": random.choice(("Heartbeat", "Routine activity", "Health check")),
                    **benign[source % len(benign)]})

    trace.sort(key=lambda item: item[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as file:
        for _, record in trace:
            file.write(json.dumps(record, separators=(",", ":")) + "\n")
    return len(trace)
