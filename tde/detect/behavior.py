"""Bounded off-hours, EWMA rate, and periodic-connection analytics."""

import json
import sqlite3
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
from math import sqrt
from statistics import fmean, pstdev
from urllib.parse import unquote, urlsplit

from tde.config import Settings
from tde.detect.windows import Windows
from tde.schema import Event, iso_utc, utc_now


@dataclass
class Rate:
    bucket: int
    count: int = 0
    seen: int = 0
    mean: float = 0.0
    variance: float = 0.0
    fired: bool = False

    def rotate(self, bucket: int, alpha: float) -> None:
        # Cap a previously flagged bucket's contribution to the baseline.
        sample = min(self.count, self.mean + 3 * sqrt(max(self.variance, 1))) if self.fired else self.count
        if self.seen:
            change = sample - self.mean
            self.mean += alpha * change
            self.variance = (1 - alpha) * (self.variance + alpha * change * change)
        else:
            self.mean = float(sample)
        self.seen += 1
        self.count = 0
        self.bucket = bucket
        self.fired = False


@dataclass
class Hours:
    last: float
    counts: list[int] = field(default_factory=lambda: [0] * 24)


@dataclass
class Origins:
    last: float
    seen: int = 0
    locations: dict[str, float] = field(default_factory=dict)


class Behavior:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self.privileged = {name.casefold() for name in config.privileged_users}
        self.hours: OrderedDict[tuple, Hours] = OrderedDict()
        self.rates: OrderedDict[tuple, Rate] = OrderedDict()
        self.origins: OrderedDict[tuple, Origins] = OrderedDict()
        self.dirty: set[tuple[str, tuple]] = set()

    def retain(self, kind: str, items: OrderedDict, key: tuple) -> None:
        items.move_to_end(key)
        self.dirty.add((kind, key))
        if len(items) > self.config.max_entity_keys:
            expired, _ = items.popitem(last=False)
            self.dirty.add((kind, expired))

    def restore(self, db: sqlite3.Connection) -> None:
        for kind, table, cls in (("hours", self.hours, Hours), ("rates", self.rates, Rate),
                                 ("origins", self.origins, Origins)):
            rows = db.execute("""
                SELECT entity, doc FROM baselines WHERE kind=? ORDER BY updated DESC, rowid DESC LIMIT ?
            """, (kind, self.config.max_entity_keys)).fetchall()
            for row in reversed(rows):
                parts = json.loads(row["entity"])
                if kind in {"rates", "origins"}:
                    parts[-1] = tuple(parts[-1])
                table[tuple(parts)] = cls(**json.loads(row["doc"]))

    def persist(self, db: sqlite3.Connection) -> None:
        if not self.dirty:
            return
        stamp = iso_utc(utc_now())
        for kind, key in self.dirty:
            table = {"hours": self.hours, "rates": self.rates, "origins": self.origins}[kind]
            entity_key = json.dumps(key)
            if key not in table:
                db.execute("DELETE FROM baselines WHERE kind=? AND entity=?", (kind, entity_key))
                continue
            db.execute("""
                INSERT INTO baselines VALUES (?, ?, ?, ?)
                ON CONFLICT(kind, entity) DO UPDATE SET doc=excluded.doc, updated=excluded.updated
            """, (kind, entity_key, json.dumps(asdict(table[key])), stamp))
        self.dirty.clear()

    def off_hours(self, rule, event: Event) -> bool:
        user = (event.user or "").casefold().rsplit("\\", 1)[-1]
        if not user or (user not in self.privileged and "privileged" not in event.tags):
            return False
        hour = event.timestamp.hour
        configured = self.config.baseline_hours.get(user)
        if configured is not None:
            start, end = configured
            in_hours = start <= hour < end if start <= end else hour >= start or hour < end
            return not in_hours
        key = (rule.id, user)
        stamp = event.timestamp.timestamp()
        baseline = self.hours.get(key)
        if baseline is None or stamp - baseline.last > 30 * 86400:
            baseline = self.hours[key] = Hours(stamp)
        if stamp < baseline.last:
            return False
        baseline.last = stamp
        self.retain("hours", self.hours, key)
        count = sum(baseline.counts)
        off_hours = count >= rule.detection.get("warmup", 12) and baseline.counts[hour] / count < 0.05
        baseline.counts[hour] += 1
        return off_hours

    def rate(self, rule, event: Event, key: tuple) -> bool:
        if not key:
            return False
        token = (rule.id, rule.window, key)
        bucket = int(event.timestamp.timestamp() // rule.window)
        state = self.rates.get(token)
        if state is None or (bucket - state.bucket) * rule.window >= 86400:
            state = self.rates[token] = Rate(bucket)
        if bucket < state.bucket:
            return False
        self.retain("rates", self.rates, token)
        if bucket > state.bucket:
            state.rotate(bucket, rule.detection.get("alpha", 0.2))
        state.count += 1
        if state.fired or state.seen < rule.detection.get("warmup", 12):
            return False
        z = (state.count - state.mean) / sqrt(max(state.variance, 1))
        if z >= rule.detection.get("z", 3):
            state.fired = True
            return True
        return False

    @staticmethod
    def beacon(rule, event: Event, windows: Windows, key: tuple) -> bool:
        now = event.timestamp.timestamp()
        window = windows.get(rule.id, key, now, rule.window)
        if window is None or (window.samples and now == window.samples[-1][0]):
            return False
        windows.add(window, now)
        samples = rule.detection.get("samples", 6)
        if len(window.samples) < samples:
            return False
        times = [stamp for stamp, _ in list(window.samples)[-samples:]]
        intervals = [b - a for a, b in zip(times, times[1:], strict=False)]
        mean = fmean(intervals)
        return mean >= rule.detection.get("minimum_period", 5) and (
            pstdev(intervals) / mean <= rule.detection.get("jitter", 0.15)
        )

    def new_origin(self, rule, event: Event, key: tuple) -> bool:
        if not event.src_ip:
            return False
        stamp = event.timestamp.timestamp()
        token = (rule.id, tuple(str(value).casefold() for value in key))
        profile = self.origins.get(token)
        if profile is None or stamp - profile.last > 30 * 86400:
            profile = self.origins[token] = Origins(stamp)
        if stamp < profile.last:
            return False
        for known, added in list(profile.locations.items()):
            if stamp - added > 30 * 86400:
                del profile.locations[known]
        origins = [f"ip:{event.src_ip}"]
        if event.src_country:
            origins.append(f"country:{event.src_country}")
        if event.src_asn:
            origins.append(f"asn:{event.src_asn}")
        ready = bool(profile.locations) and profile.seen >= rule.detection.get("warmup", 3)
        novel = any(origin not in profile.locations for origin in origins)
        profile.last = stamp
        profile.seen += 1
        profile.locations.update(dict.fromkeys(origins, stamp))
        if len(profile.locations) > 128:
            oldest = sorted(profile.locations, key=profile.locations.get)[:len(profile.locations) - 128]
            for origin in oldest:
                del profile.locations[origin]
        self.retain("origins", self.origins, token)
        return ready and novel

    def unusual_agent(self, event: Event) -> bool:
        if not (event.url and event.user_agent and self.config.admin_agent_patterns):
            return False
        try:
            path = urlsplit(unquote(event.url)).path.rstrip("/")
        except ValueError:
            return False
        targets = (prefix.rstrip("/") for prefix in self.config.admin_paths)
        return any(path == target or path.startswith(target + "/") for target in targets) and not any(
            fnmatchcase(event.user_agent.casefold(), pattern.casefold()) for pattern in self.config.admin_agent_patterns
        )

    def refresh(self, keep: set[str]) -> None:
        for kind, table in (("rates", self.rates), ("hours", self.hours), ("origins", self.origins)):
            for key in list(table):
                if key[0] not in keep:
                    del table[key]
                    self.dirty.add((kind, key))
