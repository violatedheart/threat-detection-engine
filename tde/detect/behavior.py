"""Bounded off-hours, EWMA rate, and periodic-connection analytics."""

from collections import OrderedDict
from dataclasses import dataclass, field
from math import sqrt
from statistics import fmean, pstdev

from tde.config import Settings
from tde.detect.windows import Windows
from tde.schema import Event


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


class Behavior:
    def __init__(self, config: Settings) -> None:
        self.config = config
        self.privileged = {name.casefold() for name in config.privileged_users}
        self.hours: OrderedDict[tuple, Hours] = OrderedDict()
        self.rates: OrderedDict[tuple, Rate] = OrderedDict()

    def retain(self, items: OrderedDict, key: tuple) -> None:
        items.move_to_end(key)
        if len(items) > self.config.max_entity_keys:
            items.popitem(last=False)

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
        self.retain(self.hours, key)
        count = sum(baseline.counts)
        off_hours = count >= rule.detection.get("warmup", 12) and baseline.counts[hour] / count < 0.05
        baseline.counts[hour] += 1
        return off_hours

    def rate(self, rule, event: Event, key: tuple) -> bool:
        if not key:
            return False
        token = (rule.id, key)
        bucket = int(event.timestamp.timestamp() // rule.window)
        state = self.rates.get(token)
        if state is None or (bucket - state.bucket) * rule.window >= 86400:
            state = self.rates[token] = Rate(bucket)
        if bucket < state.bucket:
            return False
        self.retain(self.rates, token)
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

    def refresh(self, keep: set[str]) -> None:
        for table in (self.rates, self.hours):
            for key in list(table):
                if key[0] not in keep:
                    del table[key]
