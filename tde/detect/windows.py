"""Bounded event-time state for threshold and sequence detections."""

from collections import OrderedDict, deque
from dataclasses import dataclass, field

from tde.schema import Event


@dataclass
class Window:
    samples: deque[tuple[float, str | int | None]]
    counts: dict[str | int, int] = field(default_factory=dict)
    last: float = float("-inf")


class Windows:
    def __init__(self, max_keys: int, max_events: int) -> None:
        self.data: OrderedDict[tuple, Window] = OrderedDict()
        self.max_keys = max_keys
        self.max_events = max_events
        self.next_sweep = float("-inf")

    def get(self, rule_id: str, key: tuple, now: float, seconds: int) -> Window | None:
        if now >= self.next_sweep:
            for token, window in list(self.data.items()):
                if window.last < now - token[1]:
                    self.data.pop(token)
            self.next_sweep = now + 30
        token = (rule_id, seconds, key)
        window = self.data.get(token)
        if window is None:
            if len(self.data) >= self.max_keys:
                self.data.popitem(last=False)
            window = self.data[token] = Window(deque())
        if now < window.last:
            return None
        window.last = now
        self.data.move_to_end(token)
        while window.samples and window.samples[0][0] < now - seconds:
            self.remove_oldest(window)
        return window

    @staticmethod
    def remove_oldest(window: Window) -> None:
        _, value = window.samples.popleft()
        if value is not None:
            count = window.counts[value] - 1
            if count:
                window.counts[value] = count
            else:
                del window.counts[value]

    def add(self, window: Window, now: float, value: str | int | None = None) -> None:
        if len(window.samples) >= self.max_events:
            self.remove_oldest(window)
        window.samples.append((now, value))
        if value is not None:
            window.counts[value] = window.counts.get(value, 0) + 1


def entity(event: Event, fields: list[str]) -> tuple:
    return tuple(getattr(event, name) for name in fields)
