import json

import pytest

from tde.config import Settings
from tde.parse import parse_line


def test_web():
    event = parse_line(
        '192.0.2.1 - - [11/Dec/2026:07:00:00 +0530] "GET /%3Cscript%3E HTTP/1.1" '
        '404 0 "-" "ExampleBrowser"', "auto", Settings(),
    )
    assert event.document()["@timestamp"] == "2026-12-11T01:30:00.000Z"
    assert (event.http_status, event.url, event.user_agent) == (404, "/%3Cscript%3E", "ExampleBrowser")


def test_endpoint():
    doc = {
        "System": {"EventID": 1, "Computer": "workstation"},
        "EventData": {"UtcTime": "2026-12-11 01:30:00.000", "Image": r"C:\Windows\PowerShell.exe",
                      "Hashes": "MD5=" + "b" * 32 + ",SHA256=" + "a" * 64},
    }
    event = parse_line(json.dumps(doc), "auto", Settings())
    assert (event.process_name, event.file_hash, event.event_action) == (
        "PowerShell.exe", "a" * 64, "process_create",
    )


def test_network():
    event = parse_line("ACTION=DROP SRC=2001:db8::1 DST=10.0.0.2 DPT=443", "auto", Settings())
    assert (event.dst_port, event.src_ip, event.outcome) == (443, "2001:db8::1", "drop")


def test_zeek():
    record = "1700000000.0\tC1\t192.0.2.1\t12000\t10.0.0.2\t443\ttcp\tssl\t0.5"
    with pytest.raises(ValueError, match="disabled"):
        parse_line(record, "zeek", Settings())
    event = parse_line(record, "zeek", Settings(enable_zeek=True))
    assert (event.event_action, event.src_port, event.dst_port) == ("connection", 12000, 443)


def test_wazuh():
    raw = '{"agent":{"name":"lab"},"data":{"srcip":"192.0.2.99"},"rule":{"description":"demo"}}'
    event = parse_line(raw, "wazuh", Settings(enable_wazuh=True))
    assert (event.host, event.src_ip, event.message) == ("lab", "192.0.2.99", "demo")


def test_generic_json_and_syslog():
    event = parse_line('{"message":"healthy","intel":[{"reputation":100}]}', "auto", Settings())
    assert event.message == "healthy"
    assert event.intel == []
    event = parse_line("<13>Dec 11 03:23:00 host app[1]: ready", "syslog", Settings())
    assert (event.host, event.message) == ("host", "ready")
    event = parse_line('<13>1 2026-12-11T03:23:00Z router app 1 tag [example a="b"] ready',
                       "syslog", Settings())
    assert (event.host, event.message) == ("router", "ready")


@pytest.mark.parametrize("raw", ['null', '[]', '{"src_ip":"invalid"}', '{"host":"\\ud800"}'])
def test_malformed_records(raw):
    with pytest.raises(ValueError):
        parse_line(raw, "json", Settings())
