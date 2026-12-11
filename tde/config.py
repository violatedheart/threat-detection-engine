"""Validated YAML settings and environment overrides."""

import os
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

Source = Literal["auto", "auth", "web", "endpoint", "network", "zeek", "wazuh", "json", "syslog",
                 "journal", "audit", "winevent"]
OperatingSystem = Literal["linux", "windows", "macos"]


class Tail(BaseModel):
    path: Path
    source: Source = "auto"
    from_start: bool = False
    host: str | None = None
    silent_minutes: int | None = Field(None, ge=0, le=10080)
    platforms: list[OperatingSystem] = Field(default_factory=list)


class WindowsEvents(BaseModel):
    model_config = ConfigDict(extra="forbid")
    channels: list[str] = Field(default_factory=list, max_length=16)
    history_hours: int = Field(24, ge=0, le=168)
    poll_seconds: int = Field(15, ge=2, le=600)

    @field_validator("channels")
    @classmethod
    def distinct_channels(cls, channels: list[str]) -> list[str]:
        if any(not channel.strip() or len(channel) > 128 or "\x00" in channel for channel in channels):
            raise ValueError("invalid Windows Event Log channel")
        if len({channel.casefold() for channel in channels}) != len(channels):
            raise ValueError("Windows Event Log channels must be unique")
        return channels


class Journal(BaseModel):
    enabled: bool = False
    fallback_auth: bool = False
    from_start: bool = False
    units: list[str] = Field(default_factory=lambda: ["ssh.service", "sshd.service"])


class Suppression(BaseModel):
    rule_id: str
    field: Literal["src_ip", "dst_ip", "user", "host"]
    value: str
    expires: date | None = None


class ScheduledJob(BaseModel):
    command: str = Field(min_length=1, max_length=512)
    user: str | None = None
    host: str | None = None


class Allowlist(BaseModel):
    model_config = ConfigDict(extra="forbid")
    networks: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    scheduled_jobs: list[ScheduledJob] = Field(default_factory=list)


class RuleOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int | None = Field(None, ge=1, le=100000)
    window: int | None = Field(None, ge=1, le=86400)
    enabled: bool | None = None
    cooldown: int | None = Field(None, ge=0, le=86400)
    warmup: int | None = Field(None, ge=1)
    z: float | None = Field(None, ge=0.1, le=100)
    samples: int | None = Field(None, ge=3, le=1024)


class Channel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    min_priority: Literal["low", "medium", "high", "critical"] = "high"
    max_per_hour: int = Field(12, ge=1, le=300)
    cooldown: int = Field(300, ge=0, le=86400)
    daily_digest: bool = False


class EmailChannel(Channel):
    server: str = "localhost"
    port: int = Field(587, ge=1, le=65535)
    tls: Literal["starttls", "ssl"] = "starttls"


class Notifications(BaseModel):
    model_config = ConfigDict(extra="forbid")
    telegram: Channel = Field(default_factory=Channel)
    email: EmailChannel = Field(default_factory=EmailChannel)
    webhook: Channel = Field(default_factory=Channel)
    dashboard_url: str = "http://localhost:8000"
    max_pending_per_channel: int = Field(1000, ge=16, le=10000)


class Authentication(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    username: str = Field("analyst", min_length=1, max_length=64)
    hours: int = Field(8, ge=1, le=24)
    secure_cookie: bool = False
    attempts_per_minute: int = Field(5, ge=1, le=15)


class Retention(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    raw_days: int = Field(30, ge=1)
    alert_days: int = Field(180, ge=1)
    max_db_mb: int = Field(1024, ge=16)
    backup_days: int = Field(7, ge=1, le=365)
    backup_dir: Path | None = None


class Weights(BaseModel):
    severity: float = Field(0.59, ge=0)
    asset: float = Field(0.25, ge=0)
    intel: float = Field(0.16, ge=0)
    confidence: float = Field(0.14, ge=0)
    correlation: float = Field(9, ge=0, le=100)


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    database: Path = Path("data/runtime/tde.sqlite3")
    dead_letter: Path = Path("data/runtime/dead-letter.ndjson")
    rules_dir: Path = Path("rules")
    intel_dir: Path = Path("data/intel")
    host: str = "127.0.0.1"
    allow_remote: bool = False
    trusted_hosts: list[str] = Field(default_factory=list)
    auth: Authentication = Field(default_factory=Authentication)
    retention: Retention = Field(default_factory=Retention)
    config_path: Path | None = Field(None, exclude=True)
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
    allowlist: list[str] | Allowlist = Field(default_factory=list)
    suppressions: list[Suppression] = Field(default_factory=list)
    learning_days: int = Field(0, ge=0, le=365)
    rule_overrides: dict[str, RuleOverride] = Field(default_factory=dict)
    notifications: Notifications = Field(default_factory=Notifications)
    secrets_file: Path | None = None
    baseline_hours: dict[str, list[int]] = Field(default_factory=dict)
    privileged_users: list[str] = Field(default_factory=lambda: ["root", "admin", "administrator"])
    tails: list[Tail] = Field(default_factory=list)
    journal: Journal = Field(default_factory=Journal)
    windows_events: WindowsEvents = Field(default_factory=WindowsEvents)
    source_silent_minutes: int = Field(0, ge=0, le=10080)
    syslog_port: int = Field(0, ge=0, le=65535)
    enable_zeek: bool = False
    enable_wazuh: bool = False
    enable_metrics: bool = False
    intel_feed_url: str | None = None
    intel_daily_fetch: bool = False
    enable_remote_intel: bool = False
    intel_cache_ttl: int = Field(3600, ge=60, le=604800)
    abuseipdb_key: SecretStr | None = None
    virustotal_key: SecretStr | None = None
    geoip_file: Path | None = None
    admin_paths: list[str] = Field(default_factory=lambda: ["/admin"])
    admin_agent_patterns: list[str] = Field(default_factory=list)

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
    data.pop("demo_mode", None)
    for name, field in Settings.model_fields.items():
        key = f"TDE_{name.upper()}"
        if key in os.environ:
            value = os.environ[key]
            data[name] = value if name.endswith("_key") or field.annotation is str else yaml.safe_load(value)
    config = Settings.model_validate(data)
    config.config_path = path.resolve() if path.is_file() else None
    if config.retention.backup_dir:
        config.retention.backup_dir = path.parent.resolve() / config.retention.backup_dir
    if config.geoip_file:
        config.geoip_file = path.parent.resolve() / config.geoip_file
    if config.secrets_file:
        config.secrets_file = path.parent.resolve() / config.secrets_file
        file_secrets = load_secrets(config.secrets_file) if config.secrets_file.is_file() else {}
        for name in ("ingest_key", "abuseipdb_key", "virustotal_key"):
            if not getattr(config, name) and (value := file_secrets.get(f"TDE_{name.upper()}")):
                setattr(config, name, SecretStr(value))
    for name in ("database", "dead_letter", "rules_dir", "intel_dir"):
        setattr(config, name, path.parent.resolve() / getattr(config, name))
    for tail in config.tails:
        tail.path = path.parent.resolve() / tail.path
    if len({tail.path for tail in config.tails}) != len(config.tails):
        raise ValueError("each file tail needs a unique path")
    return config


def load_secrets(path: Path | None) -> dict[str, str]:
    """Read literal TDE variables. Values in the environment take precedence."""
    configured = {}
    if path and path.exists():
        if os.name != "nt" and path.stat().st_mode & 0o077:
            raise ValueError("secrets_file must have permissions 0600 or stricter")
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, separator, value = line.partition("=")
            if not separator or not key.startswith("TDE_") or not key.replace("_", "").isalnum():
                raise ValueError("invalid variable in secrets_file")
            configured[key] = value.strip().strip('"').strip("'")
    return configured | {key: value for key, value in os.environ.items() if key.startswith("TDE_")}
