"""Local indicators, optional reputation providers, and feed refresh."""

import asyncio
import csv
import json
import logging
import re
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address, ip_network
from time import monotonic, time
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from pydantic import BaseModel, Field

from tde.config import Settings
from tde.schema import Event, IntelHit

LOG = logging.getLogger(__name__)
HASH = re.compile(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})")
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{1,63}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize(kind: str, raw: str) -> str:
    value = raw.strip()
    if kind == "ip":
        return str(ip_address(value))
    if kind == "domain":
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
        if DOMAIN.fullmatch(value):
            return value
    if kind == "url":
        parts = urlsplit(value)
        if parts.scheme in {"http", "https"} and parts.hostname and not parts.username:
            host = parts.hostname.lower().rstrip(".")
            try:
                address = ip_address(host)
            except ValueError:
                host = normalize("domain", host)
            else:
                host = f"[{address}]" if address.version == 6 else str(address)
            port = parts.port
            if port is not None and (parts.scheme, port) not in {("http", 80), ("https", 443)}:
                host = f"{host}:{port}"
            return urlunsplit((parts.scheme, host, parts.path or "/", parts.query, ""))
    if kind == "hash" and HASH.fullmatch(value.lower()):
        return value.lower()
    raise ValueError(f"invalid {kind} indicator")


class Entry(BaseModel):
    kind: str
    value: str
    reputation: int = Field(ge=0, le=100)
    feed: str = ""


def parse_feed(data: bytes, fallback: str) -> list[Entry]:
    records = json.loads(data)
    if not isinstance(records, list):
        raise ValueError("feeds must contain a JSON array")
    entries = []
    for record in records:
        entry = Entry.model_validate(record)
        entry.value = normalize(entry.kind, entry.value)
        entry.feed = entry.feed or fallback
        entries.append(entry)
    return entries


def fetch_json(url: str, headers: dict[str, str], limit: int) -> bytes:
    """Fetch a trusted operator-configured HTTPS feed or a fixed provider endpoint."""
    if urlsplit(url).scheme != "https":
        raise ValueError("reputation sources require HTTPS")
    with build_opener(NoRedirect()).open(Request(url, headers=headers), timeout=4) as response:
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError("reputation response exceeds byte limit")
    return body


def update_feed(config: Settings, fetch: bool) -> int:
    if fetch:
        if not config.intel_feed_url:
            raise ValueError("set intel_feed_url to a trusted HTTPS feed")
        entries = parse_feed(fetch_json(config.intel_feed_url, {}, 4_000_000), "remote")
        config.intel_dir.mkdir(parents=True, exist_ok=True)
        staging = config.intel_dir / ".downloaded.tmp"
        staging.write_text(json.dumps([entry.model_dump() for entry in entries]), encoding="utf-8")
        staging.replace(config.intel_dir / "downloaded.json")
    return len(Intel(config).entries)


@dataclass(frozen=True)
class Candidate:
    kind: str
    value: str
    field: str


def candidates(event: Event) -> list[Candidate]:
    fields = [
        ("ip", event.src_ip, "src_ip"), ("ip", event.dst_ip, "dst_ip"),
        ("domain", event.dst_domain, "dst_domain"), ("hash", event.file_hash, "file_hash"),
        ("url", event.url, "url"),
    ]
    if event.url:
        try:
            host = urlsplit(event.url).hostname
            if host:
                fields.append(("domain", host, "url_domain"))
        except ValueError:
            pass
    output = []
    for kind, raw, field in fields:
        if raw:
            try:
                output.append(Candidate(kind, normalize(kind, raw), field))
            except ValueError:
                pass
    return output


class Intel:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self.entries: dict[tuple[str, str], list[Entry]] = {}
        self.signature: tuple | None = None
        self.next_check = 0.0
        self.cache: OrderedDict[tuple[str, str], tuple[float, Entry | None]] = OrderedDict()
        self.next_lookup = 0.0
        self.geography = []
        if config.geoip_file:
            with config.geoip_file.open(encoding="utf-8", newline="") as source:
                for index, entry in enumerate(csv.DictReader(source)):
                    if index >= 8192:
                        raise ValueError("offline GeoIP map exceeds 8192 entries")
                    self.geography.append((ip_network(entry["network"]), entry["country"], entry["asn"]))
            self.geography.sort(key=lambda row: row[0].prefixlen, reverse=True)
        self.geo_lookup = lru_cache(maxsize=2048)(self.geo_lookup)
        self.refresh(strict=True)

    def refresh(self, strict: bool = False) -> None:
        now = monotonic()
        if not strict and now < self.next_check:
            return
        self.next_check = now + 2
        try:
            paths = sorted(self.config.intel_dir.glob("*.json"))
            signature = tuple((path.name, path.stat().st_mtime_ns) for path in paths)
            if signature == self.signature:
                return
            self.signature = signature
            entries: dict[tuple[str, str], list[Entry]] = {}
            for path in paths:
                for entry in parse_feed(path.read_bytes(), path.stem):
                    entries.setdefault((entry.kind, entry.value), []).append(entry)
            self.entries = entries
        except (ValueError, OSError, RecursionError) as exc:
            if strict:
                raise
            LOG.warning("intel_reload_rejected", extra={"reason": str(exc)})

    def enrich(self, event: Event) -> None:
        if self.geography and event.src_ip:
            event.src_country, event.src_asn = self.geo_lookup(event.src_ip)
        for candidate in candidates(event):
            entries = self.entries.get((candidate.kind, candidate.value), [])
            if not entries and self.config.enable_remote_intel:
                remote = self.remote(candidate)
                entries = [remote] if remote else []
            event.intel.extend(
                IntelHit(kind=entry.kind, value=entry.value, reputation=entry.reputation,
                         feed=entry.feed, field=candidate.field)
                for entry in entries
            )

    def geo_lookup(self, value: str) -> tuple[str | None, str | None]:
        ip = ip_address(value)
        for network, country, asn in self.geography:
            if ip in network:
                return country or None, asn or None
        return None, None

    def remote(self, candidate: Candidate) -> Entry | None:
        now = monotonic()
        key = (candidate.kind, candidate.value)
        cached = self.cache.get(key)
        if cached and cached[0] > now:
            self.cache.move_to_end(key)
            return cached[1]
        if now < self.next_lookup:
            return None
        ip_key, vt_key = self.config.abuseipdb_key, self.config.virustotal_key
        if candidate.kind == "ip" and ip_key and ip_address(candidate.value).is_global:
            provider = "AbuseIPDB"
            query = urlencode({"ipAddress": candidate.value, "maxAgeInDays": 90})
            url = f"https://api.abuseipdb.com/api/v2/check?{query}"
            headers = {"Key": ip_key.get_secret_value(), "Accept": "application/json"}
        elif candidate.kind == "hash" and vt_key and len(candidate.value) in {32, 40, 64}:
            provider = "VirusTotal"
            url = f"https://www.virustotal.com/api/v3/files/{candidate.value}"
            headers = {"x-apikey": vt_key.get_secret_value()}
        else:
            return None
        self.next_lookup = now + 15
        entry = None
        try:
            data = json.loads(fetch_json(url, headers, 512_000))["data"]
            if provider == "AbuseIPDB":
                reputation = int(data["abuseConfidenceScore"])
            else:
                stats = data["attributes"]["last_analysis_stats"]
                reputation = round(100 * stats["malicious"] / max(1, sum(stats.values())))
            if reputation >= 20:
                entry = Entry(kind=candidate.kind, value=candidate.value, feed=provider,
                              reputation=reputation)
        except (ValueError, OSError, URLError, KeyError, TypeError, AttributeError):
            LOG.warning("intel_provider_unavailable", extra={"provider": provider})
        self.cache[key] = (now + self.config.intel_cache_ttl, entry)
        self.cache.move_to_end(key)
        if len(self.cache) > 2048:
            self.cache.popitem(last=False)
        return entry


def feed_ages(config: Settings) -> list[dict]:
    result = []
    for path in sorted(config.intel_dir.glob("*.json")):
        try:
            result.append({"name": path.stem, "age_seconds": max(0, int(time() - path.stat().st_mtime))})
        except FileNotFoundError:
            continue
    return result


async def feed_worker(config: Settings) -> None:
    while config.intel_daily_fetch:
        downloaded = config.intel_dir / "downloaded.json"
        try:
            if not downloaded.exists() or time() - downloaded.stat().st_mtime >= 86400:
                await asyncio.to_thread(update_feed, config, True)
                LOG.info("intel_feed_updated")
        except (OSError, ValueError, RecursionError) as exc:
            LOG.warning("intel_feed_refresh_failed", extra={"reason": type(exc).__name__})
        await asyncio.sleep(3600)
