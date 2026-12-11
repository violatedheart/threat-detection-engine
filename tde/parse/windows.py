"""Normalize Windows Event Log XML while preserving the source record."""

from ipaddress import ip_address
from pathlib import PureWindowsPath
from xml.etree import ElementTree as ET

from tde.parse.formats import parse_endpoint

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"


def address(text: str | None) -> str | None:
    if not text:
        return None
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def number(text: str | None) -> int | None:
    return int(text) if text and text.isascii() and text.isdecimal() and len(text) <= 19 else None


def parse_windows_xml(raw: str) -> dict:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError("invalid Windows event XML") from exc
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("missing Windows event system fields")
    provider = system.find("e:Provider", NS)
    stamp = system.find("e:TimeCreated", NS)
    event_code = number(system.findtext("e:EventID", namespaces=NS))
    event_name = provider.get("Name", "") if provider is not None else ""
    channel = system.findtext("e:Channel", namespaces=NS)
    if event_code is None or stamp is None or not stamp.get("SystemTime"):
        raise ValueError("missing Windows event code or timestamp")
    fields = {entry.get("Name", ""): entry.text or "" for entry in root.findall("e:EventData/e:Data", NS)}
    host = system.findtext("e:Computer", namespaces=NS)
    normalized = {
        "@timestamp": stamp.get("SystemTime"), "host": host,
        "source_type": "winevent", "event_category": "system", "event_action": "windows_event",
        "event_code": event_code, "event_provider": event_name, "event_channel": channel,
        "record_id": number(system.findtext("e:EventRecordID", namespaces=NS)),
        "message": f"{event_name or 'Windows'} event {event_code}",
    }
    if event_name == SECURITY_PROVIDER:
        if event_code in {4624, 4625}:
            remote = address(fields.get("IpAddress"))
            logon_type = number(fields.get("LogonType"))
            port = number(fields.get("IpPort"))
            normalized.update(
                event_category="authentication", event_action="windows_logon",
                user=fields.get("TargetUserName") or None, src_ip=remote, logon_type=logon_type,
                src_port=port if remote and port is not None and port <= 65535 else None,
                outcome="success" if event_code == 4624 else "failure",
            )
        elif event_code == 4720:
            normalized.update(event_category="authentication", event_action="account_created",
                              user=fields.get("TargetUserName") or None)
        elif event_code == 4697:
            normalized.update(event_action="service_installed", service_name=fields.get("ServiceName"),
                              command_line=fields.get("ServiceFileName"), user=fields.get("SubjectUserName"))
        elif event_code == 4688:
            image = fields.get("NewProcessName")
            normalized.update(source_type="endpoint", event_category="process", event_action="process_create",
                              process_name=PureWindowsPath(image).name if image else None,
                              parent_process=fields.get("ParentProcessName") or None,
                              command_line=fields.get("CommandLine") or None, user=fields.get("SubjectUserName"))
    elif event_name == "Service Control Manager":
        if event_code == 7045:
            normalized.update(event_action="service_installed", service_name=fields.get("ServiceName"),
                              command_line=fields.get("ImagePath"), user=fields.get("AccountName"))
        elif event_code in {7031, 7034}:
            normalized.update(event_action="service_crash", service_name=fields.get("param1"))
    elif event_name == "Microsoft-Windows-Sysmon":
        normalized.update(parse_endpoint({
            "System": {"Computer": host, "EventID": event_code, "TimeCreated": stamp.get("SystemTime")},
            "EventData": fields,
        }))
    elif event_name == "Microsoft-Windows-PowerShell" and event_code == 4104:
        normalized.update(source_type="endpoint", event_category="process", event_action="script_block",
                          process_name="powershell.exe", command_line=fields.get("ScriptBlockText"))
    elif event_name == "Microsoft-Windows-Kernel-Power" and event_code == 41:
        normalized["event_action"] = "unexpected_restart"
    if channel == "Security" and event_code == 1102:
        normalized["event_action"] = "audit_log_cleared"
    return normalized
