"""Common event format and UTC timestamp handling."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class IntelHit(BaseModel):
    kind: Literal["ip", "domain", "url", "hash"]
    value: str
    reputation: int = Field(ge=0, le=100)
    feed: str
    field: str


class Event(BaseModel):
    timestamp: datetime = Field(default_factory=utc_now, alias="@timestamp")
    host: str | None = None
    source_type: str = "generic"
    event_category: str = "other"
    event_action: str = "message"
    event_code: int | None = None
    event_provider: str | None = None
    event_channel: str | None = None
    record_id: int | None = None
    logon_type: int | None = None
    service_name: str | None = None
    outcome: str | None = None
    user: str | None = None
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    src_country: str | None = None
    src_asn: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    dst_domain: str | None = None
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    file_hash: str | None = None
    file_path: str | None = None
    url: str | None = None
    http_method: str | None = None
    http_status: int | None = Field(default=None, ge=100, le=599)
    user_agent: str | None = None
    message: str = ""
    raw: str = ""
    tags: list[str] = Field(default_factory=list)
    intel: list[IntelHit] = Field(default_factory=list)

    @field_validator("timestamp")
    @classmethod
    def to_utc(cls, value: datetime) -> datetime:
        value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        if not 1970 <= value.year <= 9998:
            raise ValueError("timestamp must be between 1970 and 9998 UTC")
        return value

    def document(self) -> dict:
        doc = self.model_dump(mode="json", by_alias=True)
        doc["@timestamp"] = iso_utc(self.timestamp)
        return doc
