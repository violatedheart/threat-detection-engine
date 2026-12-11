"""Parsers for HTTP access, endpoint telemetry, and network flow records."""

import re
import shlex
from datetime import UTC, datetime
from pathlib import PureWindowsPath

WEB = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<stamp>[^]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?:\d+|-) "(?P<referer>[^"]*)" '
    r'"(?P<agent>.*)"(?: .*)?$'
)
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
HASH = re.compile(r"(?i)\b(?:sha256|sha1|md5)=([a-f0-9]{32,64})\b")


def parse_web(line: str) -> dict:
    match = WEB.fullmatch(line)
    if not match:
        raise ValueError("invalid combined access log")
    day, month, date = match["stamp"].split("/", 2)
    year, clock = date.split(":", 1)
    clock, offset = clock.split()
    stamp = datetime.fromisoformat(
        f"{year}-{MONTHS.index(month) + 1:02}-{int(day):02}T{clock}{offset}"
    )
    request = match["request"].split()
    status = int(match["status"])
    return {
        "@timestamp": stamp,
        "source_type": "web", "event_category": "web", "event_action": "request",
        "outcome": "success" if status < 400 else "failure", "src_ip": match["ip"],
        "user": None if match["user"] == "-" else match["user"],
        "http_method": request[0] if len(request) > 1 else None,
        "url": request[1] if len(request) > 1 else None,
        "http_status": status, "user_agent": match["agent"], "message": match["request"],
    }


def parse_endpoint(data: dict) -> dict:
    system = data.get("System", {})
    details = data.get("EventData", data)
    if not isinstance(system, dict) or not isinstance(details, dict):
        raise ValueError("invalid Windows event")
    time = system.get("TimeCreated")
    if isinstance(time, dict):
        time = time.get("SystemTime", time.get("@SystemTime"))
    event_id = str(system.get("EventID", data.get("EventID", "")))
    image = details.get("Image")
    hashes = HASH.findall(str(details.get("Hashes", "")))
    normalized = {
        "source_type": "endpoint", "event_category": "process",
        "event_action": {"1": "process_create", "3": "connection", "11": "file_create"}.get(
            event_id, "endpoint_event"
        ),
        "host": system.get("Computer", data.get("Computer")),
        "user": details.get("User"), "command_line": details.get("CommandLine"),
        "process_name": PureWindowsPath(str(image)).name if image else None,
        "parent_process": details.get("ParentImage"), "file_hash": max(hashes, key=len, default=None),
        "src_ip": details.get("SourceIp"), "src_port": details.get("SourcePort"),
        "dst_ip": details.get("DestinationIp"), "dst_port": details.get("DestinationPort"),
        "dst_domain": details.get("DestinationHostname"),
        "message": data.get("Message", f"Endpoint event {event_id}".strip()),
    }
    if stamp := time or details.get("UtcTime"):
        normalized["@timestamp"] = stamp
    for key, value in data.items():
        if key in {"@timestamp", "event_action", "event_category", "outcome", "host", "user",
                   "command_line", "process_name", "parent_process", "file_hash", "src_ip",
                   "src_port", "dst_ip", "dst_port", "dst_domain", "message", "tags"}:
            normalized[key] = value
    return normalized


def parse_network(line: str, enable_zeek: bool) -> dict:
    if "\t" in line:
        columns = line.split("\t")
        if len(columns) < 9:
            raise ValueError("short conn.log record")
        if not enable_zeek:
            raise ValueError("Zeek TSV parser is disabled")
        stamp, _, src, sport, dst, dport, _, _, _ = columns[:9]
        return {"@timestamp": datetime.fromtimestamp(float(stamp), UTC), "src_ip": src,
                "src_port": sport, "dst_ip": dst, "dst_port": dport, "message": "Zeek connection"}
    values = {}
    for token in shlex.split(line):
        key, sep, value = token.partition("=")
        if sep:
            values[key.upper()] = value
    if not values.get("SRC") or not values.get("DST"):
        raise ValueError("expected firewall SRC and DST fields")
    return {"src_ip": values["SRC"], "src_port": values.get("SPT"), "dst_ip": values["DST"],
            "dst_port": values.get("DPT"), "outcome": values.get("ACTION", "").lower() or None,
            "message": line}


def network_json(data: dict) -> dict:
    return {
        **data,
        "src_ip": data.get("src_ip", data.get("id.orig_h")),
        "src_port": data.get("src_port", data.get("id.orig_p")),
        "dst_ip": data.get("dst_ip", data.get("id.resp_h")),
        "dst_port": data.get("dst_port", data.get("id.resp_p")),
        **({"@timestamp": data["ts"]} if "ts" in data and "@timestamp" not in data else {}),
    }


def wazuh_json(data: dict) -> dict:
    agent, details, rule = data.get("agent", {}), data.get("data", {}), data.get("rule", {})
    if not all(isinstance(part, dict) for part in (agent, details, rule)):
        raise ValueError("invalid Wazuh alert")
    win = details.get("win")
    if isinstance(win, dict) and isinstance(win.get("eventdata"), dict):
        system = win.get("system", {})
        if not isinstance(system, dict):
            raise ValueError("invalid Wazuh Windows system fields")
        normalized = parse_endpoint({"System": {
            "EventID": system.get("eventID"), "Computer": system.get("computer"),
            "TimeCreated": system.get("systemTime"),
        }, "EventData": {
            key[:1].upper() + key[1:]: value for key, value in win["eventdata"].items()
        }})
    else:
        normalized = {
            "source_type": "wazuh", "src_ip": details.get("srcip"),
            "dst_ip": details.get("dstip"), "user": details.get("dstuser", details.get("srcuser")),
        }
    normalized["host"] = agent.get("name") or normalized.get("host")
    normalized["message"] = rule.get("description", data.get("full_log", "Wazuh alert"))
    if "timestamp" in data:
        normalized["@timestamp"] = data["timestamp"]
    return normalized
