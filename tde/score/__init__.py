"""Configurable alert scoring."""

from tde.config import Settings
from tde.detect import Rule
from tde.schema import Event

SEVERITY = {"low": 25, "medium": 50, "high": 75, "critical": 100}


def priority(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 68:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def score_alert(event: Event, rule: Rule, config: Settings, previous: int) -> tuple[int, dict]:
    weights = config.weights
    asset = min(100, max(0, config.assets.get(event.host or "", config.asset_default)))
    reputation = max((hit.reputation for hit in event.intel), default=0)
    factors = {
        "severity": SEVERITY[rule.severity] * weights.severity,
        "asset": asset * weights.asset,
        "intel": reputation * weights.intel,
        "confidence": rule.confidence * weights.confidence,
        "correlation": min(max(previous, 0), 3) / 3 * weights.correlation,
    }
    return min(100, max(0, round(sum(factors.values())))), {
        key: round(value, 3) for key, value in factors.items()
    }
