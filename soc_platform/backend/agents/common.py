"""Helpers shared by the detection agents: event-time sliding windows and
threshold-crossing emission (so a 1,000-packet scan yields a handful of
escalating events, not 1,000 duplicates)."""
from __future__ import annotations

from collections import deque

from ..core.events import SecurityEventData
from ..database.db import session_scope
from ..database.models import SecurityEvent


class Window:
    """Per-source deque of (ts, payload) evicted by *event time*, so live and
    uploaded (historical) logs are analysed with identical semantics."""

    __slots__ = ("items", "span")

    def __init__(self, span: float):
        self.items: deque = deque()
        self.span = span

    def add(self, ts: float, payload) -> None:
        # Keep roughly ordered; out-of-order records within the window are fine.
        self.items.append((ts, payload))
        newest = max(ts, self.items[-1][0])
        while self.items and newest - self.items[0][0] > self.span:
            self.items.popleft()

    def since(self, ts_from: float):
        return [p for t, p in self.items if t >= ts_from]

    def all(self):
        return [p for _, p in self.items]

    def newest(self) -> float:
        return self.items[-1][0] if self.items else 0.0

    def __len__(self):
        return len(self.items)


class LevelGate:
    """Emit when a metric crosses into a higher level; re-arm after a quiet period."""

    def __init__(self):
        self.state: dict[tuple, tuple[int, float]] = {}

    def check(self, key: tuple, value: float, levels: list[float], ts: float, rearm: float) -> int | None:
        level = -1
        for i, threshold in enumerate(levels):
            if value >= threshold:
                level = i
        if level < 0:
            return None
        prev_level, prev_ts = self.state.get(key, (-1, 0.0))
        if level > prev_level or ts - prev_ts > rearm:
            self.state[key] = (level, ts)
            return level
        self.state[key] = (prev_level, ts if level >= prev_level else prev_ts)
        return None

    def prune(self, newest_ts: float, max_age: float) -> None:
        stale = [k for k, (_, t) in self.state.items() if newest_ts - t > max_age]
        for k in stale:
            self.state.pop(k, None)


def persist_event(ev: SecurityEventData) -> SecurityEventData:
    with session_scope() as s:
        row = SecurityEvent(event_id=ev.event_id, ts=ev.ts, source_type=ev.source_type, agent=ev.agent,
                            source_ip=ev.source_ip, user_id=ev.user_id, category=ev.category,
                            description=ev.description[:300], severity=ev.severity,
                            detection_method=ev.detection_method, threat_score=ev.threat_score,
                            evidence=ev.evidence, related_log_ids=ev.related_log_ids[-100:],
                            related_event_ids=ev.related_event_ids, origin=ev.origin)
        s.add(row)
        s.flush()
        ev.db_id = row.id
    return ev
