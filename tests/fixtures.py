"""Small IOC fixtures written only into test databases' temporary directories."""

import json
from pathlib import Path


def write_intel(path: Path) -> Path:
    path.mkdir()
    entries = [
        {"kind": "ip", "value": "203.0.113.250", "reputation": 92},
        {"kind": "domain", "value": "rendezvous.example", "reputation": 82},
        {"kind": "url", "value": "https://payload.example/fixture", "reputation": 61},
        {"kind": "hash", "value": "a" * 64, "reputation": 76},
    ]
    (path / "fixture.json").write_text(json.dumps(entries), encoding="utf-8")
    return path
