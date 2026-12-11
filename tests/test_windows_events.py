from pathlib import Path

import pytest

from tde.collect import Checkpoint
from tde.collect.windows import Record, read_batch
from tde.config import Settings
from tde.detect import Detector
from tde.parse import parse_line

ROOT = Path(__file__).resolve().parents[1]


def trace(code: int, provider: str, channel: str, fields: dict) -> str:
    data = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in fields.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{provider}"/><EventID>{code}</EventID><EventRecordID>157</EventRecordID>'
        '<TimeCreated SystemTime="2026-11-23T17:10:00Z"/><Computer>fixture-host</Computer>'
        f'<Channel>{channel}</Channel></System><EventData>{data}</EventData></Event>'
    )


def test_windows_operational_events_fire_service_and_restart_rules():
    config = Settings(rules_dir=ROOT / "rules")
    detector = Detector(config)
    service = parse_line(trace(7045, "Service Control Manager", "System", {
        "ServiceName": "Example Service", "ImagePath": r"C:\Program Files\Example\service.exe",
    }), "winevent", config)
    assert (service.service_name, service.event_channel, service.record_id) == ("Example Service", "System", 157)
    assert {rule.id for rule in detector(service)} == {"windows-service-install"}
    for _ in range(3):
        crash = parse_line(trace(7031, "Service Control Manager", "System", {"param1": "Example Service"}),
                           "winevent", config)
        result = {rule.id for rule in detector(crash)}
    assert result == {"windows-service-crashes"}
    restart = parse_line(trace(41, "Microsoft-Windows-Kernel-Power", "System", {}), "winevent", config)
    assert {rule.id for rule in detector(restart)} == {"windows-unexpected-restart"}


def test_security_failure_uses_numeric_network_logon_and_scoped_rule():
    config = Settings(rules_dir=ROOT / "rules")
    detector = Detector(config)
    failure = parse_line(trace(4625, "Microsoft-Windows-Security-Auditing", "Security", {
        "TargetUserName": "fixture-operator", "LogonType": 10, "IpAddress": "2001:db8::12",
    }), "winevent", config)
    assert (failure.outcome, failure.src_ip, failure.logon_type) == ("failure", "2001:db8::12", 10)
    for _ in range(4):
        assert not detector(failure)
    assert {rule.id for rule in detector(failure)} == {"windows-remote-failures"}


@pytest.mark.parametrize("replaced", [False, True])
def test_channel_cursor_handles_reused_windows_record_id(monkeypatch, replaced):
    class Reader:
        def __init__(self, _: int) -> None:
            pass

        def records(self, channel, expression, limit, reverse=False):
            assert channel == "System"
            if reverse:
                return [Record(30, "", "head")]
            if expression == "*[System[EventRecordID=20]]":
                return [Record(20, "", "new-generation" if replaced else "original")]
            if replaced:
                assert expression == "*"
                return [Record(1, "", "new")]
            assert expression == "*[System[EventRecordID>20]]"
            return [Record(21, "", "next")]

    monkeypatch.setattr("tde.collect.windows.WindowsEventLog", Reader)
    records, checkpoint, gap = read_batch("System", Checkpoint("winevent:System", "winevent", 20, "original"), 24, 8192)
    assert checkpoint is None
    assert gap is replaced
    assert [record.number for record in records] == ([1] if replaced else [21])
