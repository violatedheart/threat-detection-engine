"""Capture rule criteria and context for later analyst review."""

from tde.detect import Rule
from tde.detect.conditions import FIELDS, values
from tde.schema import Event

STEPS = {
    "brute_force": ["Review successful and failed sign-ins for the account and source.",
                    "Confirm expected authentication activity with the account owner."],
    "malware": ["Inspect the process or connection in the timeline.",
                "Compare observed indicators with trusted local endpoint and inventory records."],
    "web_attack": ["Inspect the request path, response codes, and earlier requests from the client.",
                   "Check application and reverse proxy logs for related activity."],
    "reconnaissance": ["Compare the source with your scanner and monitoring inventory.",
                       "Review the affected ports or routes and check for follow-on authentication."],
    "other": ["Compare this event against scheduled work and approved changes.",
              "Review nearby records before deciding whether to escalate or suppress."],
}

WINDOWS_STEPS = {
    "service_installed": ["Open System in Event Viewer and look up the source record ID.",
                          "Verify the service image path, signer, and installation time with approved changes."],
    "service_crash": ["Review the service's recent crashes in System and Windows Reliability Monitor.",
                      "Compare when they began with software updates and recent configuration changes."],
    "unexpected_restart": ["Compare the timestamp with Reliability Monitor, update history, and power events.",
                           "Look for preceding disk, driver, or bugcheck errors. Kernel-Power reports the restart, not its cause."],
    "audit_log_cleared": ["Review the account and timestamp against authorized maintenance.",
                          "Preserve other available Security records and endpoint evidence."],
    "windows_logon": ["Verify the source address and logon type with the host owner.",
                      "Check for a successful logon from the same address after the failures."],
}


def involved_fields(value) -> set[str]:
    if isinstance(value, dict):
        return (value.keys() & FIELDS).union(*(involved_fields(record) for record in value.values()))
    if isinstance(value, list):
        return set().union(*(involved_fields(record) for record in value))
    return set()


def evidence(event: Event, rule: Rule) -> dict:
    fields = {}
    for field in sorted(involved_fields(rule.detection) | set(rule.group_by)):
        observed = [item for item in values(event, field)[:8] if isinstance(item, (str, int, float, bool))]
        if observed:
            fields[field] = [value[:250] if isinstance(value, str) else value for value in observed]
    if event.event_channel:
        for field in ("event_channel", "event_provider", "event_code", "record_id", "service_name"):
            if (value := getattr(event, field)) is not None:
                fields[field] = [value]
    instant = bool(rule.type == "threshold" and rule._instant and rule._instant(event))
    return {"type": "immediate match" if instant else rule.type, "why": rule.description,
            "fields": fields, "group_by": rule.group_by,
            "threshold": None if instant else rule.detection.get("count"), "window_seconds": rule.window,
            "recommended_steps": WINDOWS_STEPS.get(event.event_action, STEPS[rule.category])}
