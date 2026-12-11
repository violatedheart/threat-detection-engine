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
    instant = bool(rule.type == "threshold" and rule._instant and rule._instant(event))
    return {"type": "immediate match" if instant else rule.type, "why": rule.description,
            "fields": fields, "group_by": rule.group_by,
            "threshold": None if instant else rule.detection.get("count"), "window_seconds": rule.window,
            "recommended_steps": STEPS[rule.category]}
