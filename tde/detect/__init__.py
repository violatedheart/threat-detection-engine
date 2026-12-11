"""Load, validate and apply local YAML rules."""

import logging
from pathlib import Path
from time import monotonic
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from tde.config import RuleOverride, Settings
from tde.detect.behavior import Behavior
from tde.detect.conditions import Predicate, compile_condition
from tde.detect.windows import Windows, entity
from tde.schema import Event

LOG = logging.getLogger(__name__)
Severity = Literal["critical", "high", "medium", "low"]
Category = Literal["brute_force", "malware", "web_attack", "reconnaissance", "other"]
KEY_FIELDS = frozenset(Event.model_fields) - {"tags", "intel", "raw", "timestamp", "message"}


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    title: str
    description: str
    severity: Severity
    category: Category
    tags: list[str] = Field(default_factory=list)
    type: Literal["match", "threshold", "sequence", "behavior"] = "match"
    logsource: str = "*"
    detection: dict
    group_by: list[str] = Field(default_factory=list)
    window: int = Field(60, ge=1, le=86400)
    enabled: bool = True
    confidence: int = Field(85, ge=0, le=100)
    cooldown: int | None = Field(default=None, ge=0, le=86400)
    _predicate: Predicate = PrivateAttr()
    _instant: Predicate | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def validate_rule(self) -> "Rule":
        if len(set(self.group_by)) != len(self.group_by) or not set(self.group_by) <= KEY_FIELDS:
            raise ValueError("group_by needs unique event field names")
        if self.type == "match":
            self._predicate = compile_condition(self.detection)
        elif self.type in {"threshold", "sequence"}:
            spec = self.detection
            permitted = {"first", "then", "count"} if self.type == "sequence" else {
                "where", "count", "distinct", "instant",
            }
            if not spec.keys() <= permitted:
                raise ValueError(f"unexpected {self.type} setting")
            if type(spec.get("count")) is not int or not 1 <= spec["count"] <= 100000:
                raise ValueError("count must be an integer between 1 and 100000")
            if "distinct" in spec and spec["distinct"] not in KEY_FIELDS:
                raise ValueError("distinct requires a scalar event field")
            where = "first" if self.type == "sequence" else "where"
            self._predicate = compile_condition(spec.get(where))
            instant = "then" if self.type == "sequence" else "instant"
            if instant in spec or self.type == "sequence":
                self._instant = compile_condition(spec.get(instant))
            if self.type == "sequence" and not self.group_by:
                raise ValueError("sequence rules require an entity in group_by")
        else:
            self.validate_behavior()
        return self

    def validate_behavior(self) -> None:
        spec = self.detection
        ranges = {
            "off_hours": {"warmup": (1, 100000)},
            "rate": {"warmup": (1, 100000), "alpha": (0.01, 1), "z": (0.1, 100)},
            "beacon": {"samples": (3, 1024), "minimum_period": (1, 86400), "jitter": (0, 1)},
            "new_origin": {"warmup": (1, 100000)},
            "unusual_agent": {},
        }
        analytic = spec.get("analytic")
        if not isinstance(analytic, str) or analytic not in ranges:
            raise ValueError("unknown behavior analytic")
        allowed = ranges[analytic]
        if not spec.keys() <= allowed.keys() | {"analytic", "where"} or not self.group_by:
            raise ValueError("behavior has unknown settings or missing group_by")
        for field, (low, high) in allowed.items():
            if field in spec and (
                type(spec[field]) not in (int, float) or not low <= spec[field] <= high
                or (field in {"samples", "warmup"} and type(spec[field]) is not int)
            ):
                raise ValueError(f"invalid behavior setting {field}")
        self._predicate = compile_condition(spec.get("where"))


def rule_paths(directory: Path) -> list[Path]:
    return sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")])


def _read_rule_sources(directory: Path) -> dict[Path, bytes]:
    sources = {}
    for path in rule_paths(directory):
        try:
            sources[path] = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
    return sources


def load_rules(directory: Path, overrides: dict[str, RuleOverride] | None = None) -> list[Rule]:
    """Read one rule per YAML file and reject duplicate IDs."""
    return _validate_rules(directory, _read_rule_sources(directory), overrides)


def _validate_rules(
    directory: Path, sources: dict[Path, bytes], overrides: dict[str, RuleOverride] | None,
) -> list[Rule]:
    rules = []
    seen = set()
    for path, source in sources.items():
        try:
            data = yaml.safe_load(source.decode("utf-8"))
            rule = Rule.model_validate(data)
            if overrides and rule.id in overrides:
                changes = overrides[rule.id].model_dump(exclude_none=True)
                state = rule.model_dump()
                for field in {"count", "samples", "warmup", "z"} & changes.keys():
                    state["detection"][field] = changes.pop(field)
                state.update(changes)
                rule = Rule.model_validate(state)
            if rule.id in seen:
                raise ValueError(f"duplicate rule ID {rule.id}")
            seen.add(rule.id)
            rules.append(rule)
        except (ValueError, TypeError, RecursionError, yaml.YAMLError) as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
    if not rules:
        raise ValueError(f"no YAML rules in {directory}")
    if overrides and (unknown := overrides.keys() - seen):
        raise ValueError("override refers to missing rules: " + ", ".join(sorted(unknown)))
    return rules


class Detector:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self._last_checked_sources = _read_rule_sources(config.rules_dir)
        self.rules = _validate_rules(config.rules_dir, self._last_checked_sources, config.rule_overrides)
        self.windows = Windows(config.max_entity_keys, config.max_window_events)
        self.behavior = Behavior(config)
        self.next_check = 0.0

    def refresh(self) -> bool:
        """Swap in a validated snapshot and retain the last good rules on error."""
        now = monotonic()
        if now < self.next_check:
            return False
        self.next_check = now + 1
        try:
            sources = _read_rule_sources(self.config.rules_dir)
            if sources == self._last_checked_sources:
                return False
            self._last_checked_sources = sources
            rules = _validate_rules(self.config.rules_dir, sources, self.config.rule_overrides)
        except (ValueError, OSError) as exc:
            LOG.warning("rule_reload_rejected", extra={"reason": str(exc)})
            return False
        for rule in rules:
            if rule.detection.get("count", rule.detection.get("samples", 0)) > self.config.max_window_events:
                LOG.warning("rule_window_capacity", extra={"rule_id": rule.id})
        old = {rule.id: rule.model_dump() for rule in self.rules}
        keep = {rule.id for rule in rules if rule.model_dump() == old.get(rule.id)}
        for token in list(self.windows.data):
            if token[0] not in keep:
                del self.windows.data[token]
        self.behavior.refresh(keep)
        self.rules = rules
        LOG.info("rules_reloaded", extra={"count": len(rules)})
        return True

    def __call__(self, event: Event) -> list[Rule]:
        return [rule for rule in self.rules if rule.enabled
                and rule.logsource in ("*", event.source_type) and self.matches(rule, event)]

    def matches(self, rule: Rule, event: Event) -> bool:
        if rule.type == "match":
            return rule._predicate(event)
        if rule.type == "threshold" and rule._instant and rule._instant(event):
            return True
        first = rule._predicate(event)
        second = rule.type == "sequence" and rule._instant(event)
        if not first and not second:
            return False
        key = entity(event, rule.group_by)
        if None in key or "" in key:
            return False
        if rule.type == "behavior":
            match rule.detection["analytic"]:
                case "off_hours":
                    return self.behavior.off_hours(rule, event)
                case "rate":
                    return self.behavior.rate(rule, event, key)
                case "beacon":
                    return self.behavior.beacon(rule, event, self.windows, key)
                case "new_origin":
                    return self.behavior.new_origin(rule, event, key)
                case "unusual_agent":
                    return self.behavior.unusual_agent(event)
        now = event.timestamp.timestamp()
        window = self.windows.get(rule.id, key, now, rule.window)
        if window is None:
            return False
        if second:
            if len(window.samples) < rule.detection["count"]:
                return False
            window.samples.clear()
            window.counts.clear()
            return True
        if rule.type == "sequence":
            self.windows.add(window, now)
            return False
        distinct = rule.detection.get("distinct")
        value = getattr(event, distinct) if distinct else None
        if distinct and value in (None, ""):
            return False
        self.windows.add(window, now, value)
        count = len(window.counts) if distinct else len(window.samples)
        return count >= rule.detection["count"]
