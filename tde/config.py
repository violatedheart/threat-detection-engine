"""Validated YAML settings and environment overrides."""

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

Source = Literal["auto", "auth", "web", "endpoint", "network", "zeek", "wazuh", "json", "syslog"]


class Tail(BaseModel):
    path: Path
    source: Source = "auto"
    from_start: bool = False


class Suppression(BaseModel):
    rule_id: str
    field: Literal["src_ip", "dst_ip", "user", "host"]
    value: str


class Weights(BaseModel):
    severity: float = Field(0.59, ge=0)
    asset: float = Field(0.25, ge=0)
    intel: float = Field(0.16, ge=0)
    confidence: float = Field(0.14, ge=0)
    correlation: float = Field(9, ge=0, le=100)


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    database: Path = Path("data/runtime/tde.sqlite3")
    dead_letter: Path = Path("data/runtime/dead-letter.ndjson")
    rules_dir: Path = Path("rules")
    intel_dir: Path = Path("data/intel")
    host: str = "127.0.0.1"
    port: int = Field(8000, ge=1, le=65535)
    ingest_key: SecretStr | None = None
    queue_size: int = Field(2048, ge=1)
    batch_size: int = Field(128, ge=1)
    max_line_bytes: int = Field(131072, ge=1024)
    cooldown: int = Field(120, ge=0)
    incident_window: int = Field(900, ge=1, le=86400)
    max_entity_keys: int = Field(10000, ge=128)
    max_window_events: int = Field(1024, ge=64)
    asset_default: int = Field(15, ge=0, le=100)
    assets: dict[str, int] = Field(default_factory=dict)
    weights: Weights = Field(default_factory=Weights)
    allowlist: list[str] = Field(default_factory=list)
    suppressions: list[Suppression] = Field(default_factory=list)
    baseline_hours: dict[str, list[int]] = Field(default_factory=dict)
    privileged_users: list[str] = Field(default_factory=lambda: ["root", "admin", "administrator"])
    tails: list[Tail] = Field(default_factory=list)
    syslog_port: int = Field(0, ge=0, le=65535)
    enable_zeek: bool = False
    enable_wazuh: bool = False
    enable_metrics: bool = False
    intel_feed_url: str | None = None
    enable_remote_intel: bool = False
    intel_cache_ttl: int = Field(3600, ge=60, le=604800)
    abuseipdb_key: SecretStr | None = None
    virustotal_key: SecretStr | None = None

    @field_validator("baseline_hours")
    @classmethod
    def valid_hours(cls, values: dict[str, list[int]]) -> dict[str, list[int]]:
        if any(len(hours) != 2 or not 0 <= hours[0] < 24 or not 0 <= hours[1] <= 24
               or hours[0] == hours[1] for hours in values.values()):
            raise ValueError("baseline_hours needs [start, end] UTC intervals")
        return {name.casefold(): hours for name, hours in values.items()}


def load_config(path: Path) -> Settings:
    """Resolve configured file paths relative to config.yaml."""
    data = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.exists() else {}
    if not isinstance(data, dict):
        raise ValueError("config.yaml must contain a mapping")
    for name, field in Settings.model_fields.items():
        key = f"TDE_{name.upper()}"
        if key in os.environ:
            value = os.environ[key]
            data[name] = value if name.endswith("_key") or field.annotation is str else yaml.safe_load(value)
    config = Settings.model_validate(data)
    for name in ("database", "dead_letter", "rules_dir", "intel_dir"):
        setattr(config, name, path.parent.resolve() / getattr(config, name))
    for tail in config.tails:
        tail.path = path.parent.resolve() / tail.path
    return config
