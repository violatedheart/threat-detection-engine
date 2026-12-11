"""Normalize Linux authentication and generic syslog messages."""

import json
import re
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from tde.config import Settings, Source
from tde.parse.formats import network_json, parse_endpoint, parse_network, parse_web, wazuh_json
from tde.parse.windows import parse_windows_xml
from tde.schema import Event, utc_now

SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)"
    r"\s+(?P<host>\S+)\s+(?P<app>[\w./@+-]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
SYSLOG_5424 = re.compile(
    r"^<\d{1,3}>1 (?P<stamp>\S+) (?P<host>\S+) (?P<app>\S+) \S+ \S+ "
    r"(?:-|\[(?:\\.|[^\\\]])*\](?:\[(?:\\.|[^\\\]])*\])*)(?: (?P<message>.*))?$"
)
SSH = re.compile(
    r"^(?P<verb>Failed|Accepted) \S+ for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)\b", re.I
)
NEW_USER = re.compile(r"\b(?:name=|user\s+['\"]?)([^\s,'\"]+)")
AUDIT_TIME = re.compile(r"\bmsg=audit\((\d+(?:\.\d+)?):\d+\)")
AUDIT_KEY = re.compile(r'\bkey="?([\w-]+)')
AUDIT_PATH = re.compile(r'\bname="([^"]+)"')
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def syslog_time(value: str, received: datetime) -> datetime:
    if "T" in value:
        return datetime.fromisoformat(value)
    month, day, clock = value.split()
    stamp = datetime.fromisoformat(
        f"{received.year}-{MONTHS.index(month) + 1:02}-{int(day):02}T{clock}"
    ).replace(tzinfo=UTC)
    return stamp.replace(year=stamp.year - 1) if stamp - received > timedelta(days=1) else stamp


def parse_syslog(line: str, received: datetime, auth: bool) -> dict:
    match = SYSLOG_5424.fullmatch(line) or SYSLOG.fullmatch(line)
    if match is None:
        raise ValueError("invalid syslog header")
    fields = match.groupdict()
    message, app = fields["message"] or "", fields["app"]
    data = {
        "@timestamp": received if fields["stamp"] == "-" else syslog_time(fields["stamp"], received),
        "host": None if fields["host"] == "-" else fields["host"],
        "message": message, "source_type": "syslog",
    }
    return syslog_message(data, app, message, auth)


def syslog_message(data: dict, app: str, message: str, auth: bool) -> dict:
    if app == "sshd":
        data.update(source_type="auth", event_category="authentication")
        login = SSH.match(message)
        if login:
            data.update(
                event_action="login", user=login["user"], src_ip=login["ip"],
                src_port=int(login["port"]),
                outcome="failure" if login["verb"].lower() == "failed" else "success",
            )
    elif app == "sudo":
        user, _, _ = message.partition(" : ")
        command = message.partition("COMMAND=")[2] or None
        failed = any(marker in message.lower() for marker in (
            "not in sudoers", "authentication failure", "incorrect password", "command not allowed",
        ))
        data.update(source_type="auth", event_category="authentication", event_action="sudo",
                    user=user.strip() or None, command_line=command,
                    outcome="failure" if failed else "success")
    elif app in {"useradd", "usermod"}:
        user = NEW_USER.search(message)
        data.update(source_type="auth", event_category="iam", event_action=app,
                    user=user[1] if user else None, command_line=f"{app} {message}")
    elif auth:
        data["source_type"] = "auth"
    return data


def parse_journal(raw: str) -> dict:
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("invalid journald record")
    message = doc["MESSAGE"] if "MESSAGE" in doc else "[journal message omitted]"
    if isinstance(message, list) and all(type(value) is int and 0 <= value <= 255 for value in message):
        message = bytes(message).decode("utf-8", errors="replace")
    if not isinstance(message, str):
        raise ValueError("invalid journald message")
    app = doc.get("SYSLOG_IDENTIFIER") or doc.get("_COMM") or ""
    if message.startswith("type=") and AUDIT_TIME.search(message):
        data = parse_audit(message)
        data["host"] = doc.get("_HOSTNAME")
        return data
    return syslog_message({
        "@timestamp": datetime.fromtimestamp(int(doc.get("__REALTIME_TIMESTAMP", 0)) / 1_000_000, UTC),
        "host": doc.get("_HOSTNAME"), "message": message, "source_type": "syslog",
    }, app, message, True)


def parse_audit(raw: str) -> dict:
    stamp = AUDIT_TIME.search(raw)
    if not stamp:
        raise ValueError("invalid auditd record")
    key, path = AUDIT_KEY.search(raw), AUDIT_PATH.search(raw)
    success = " success=yes " in f" {raw} "
    return {"@timestamp": datetime.fromtimestamp(float(stamp[1]), UTC), "source_type": "audit",
            "event_category": "file", "event_action": "file_change" if success else "audit_record",
            "outcome": "success" if success else None, "message": raw,
            "file_path": path[1] if path else None, "tags": [key[1]] if key else []}


def is_zeek_header(line: str, source: Source, config: Settings) -> bool:
    return config.enable_zeek and source in {"auto", "zeek", "network"} and line.startswith(
        ("#separator ", "#set_separator\t", "#empty_field\t", "#unset_field\t",
         "#path\t", "#open\t", "#fields\t", "#types\t", "#close\t")
    )


def parse_line(line: str, source: Source, config: Settings, received: datetime | None = None) -> Event:
    """Normalize one log record. The caller owns invalid-record handling."""
    received = received or utc_now()
    raw = line.removesuffix("\n").removesuffix("\r")
    if len(raw.encode("utf-8")) > config.max_line_bytes:
        raise ValueError("record is too large")
    if source == "winevent":
        data = parse_windows_xml(raw)
    elif source == "journal":
        data = parse_journal(raw)
    elif source == "audit" or (source == "auto" and raw.startswith("type=") and AUDIT_TIME.search(raw)):
        data = parse_audit(raw)
    elif source in {"json", "endpoint", "wazuh"} or (
        source in {"auto", "network", "zeek"} and raw.lstrip().startswith("{")
    ):
        data = json.loads(raw)
        if not isinstance(data, dict) or not data:
            raise ValueError("expected a non-empty JSON object")
        if source == "wazuh" or (source == "auto" and {"agent", "rule"} <= data.keys()):
            if not config.enable_wazuh:
                raise ValueError("Wazuh parser is disabled")
            full_log = data.get("full_log")
            data = wazuh_json(data)
            if isinstance(full_log, str) and SYSLOG.fullmatch(full_log):
                embedded = parse_syslog(full_log, received, False)
                if embedded["source_type"] == "auth":
                    embedded["host"] = data["host"] or embedded["host"]
                    embedded["@timestamp"] = data.get("@timestamp", embedded["@timestamp"])
                    data = embedded
        elif source == "endpoint" or (source == "auto" and {"EventID", "EventData", "System"} & data.keys()):
            data = parse_endpoint(data)
        elif source in {"network", "zeek"} or (source == "auto" and "id.orig_h" in data):
            if (source == "zeek" or "id.orig_h" in data) and not config.enable_zeek:
                raise ValueError("Zeek parser is disabled")
            data = dict(network_json(data), source_type="network", event_category="network",
                        event_action=data.get("event_action", "connection"))
    elif source == "web" or (source == "auto" and ' [' in raw and '" "' in raw):
        data = parse_web(raw)
    elif source in {"network", "zeek"} or (
        source == "auto" and (raw.count("\t") >= 8 or ("SRC=" in raw and "DST=" in raw))
    ):
        if source == "zeek" and not config.enable_zeek:
            raise ValueError("Zeek parser is disabled")
        data = dict(parse_network(raw, config.enable_zeek), source_type="network",
                    event_category="network", event_action="connection")
        if SYSLOG.fullmatch(raw) or SYSLOG_5424.fullmatch(raw):
            wrapped = parse_syslog(raw, received, False)
            data.update(host=wrapped["host"], **{"@timestamp": wrapped["@timestamp"]})
    elif source in {"auto", "auth", "syslog"}:
        data = parse_syslog(raw, received, source == "auth")
    else:
        raise ValueError(f"unrecognized source: {source}")
    data.pop("intel", None)
    data["raw"] = raw
    if "timestamp" in data and "@timestamp" not in data:
        data["@timestamp"] = data["timestamp"]
    data.setdefault("@timestamp", received)
    for field in ("src_ip", "dst_ip"):
        ip = data.get(field)
        if ip is not None:
            data[field] = None if ip == "-" else str(ip_address(ip))
    for field in ("src_port", "dst_port"):
        if data.get(field) == "-":
            data[field] = None
    # Verify that externally supplied text can be persisted by SQLite.
    json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    return Event.model_validate(data)
