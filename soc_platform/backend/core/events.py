"""Standardised security-event structure shared by all agents.

    event_id, timestamp, source_type, source_ip, user_id, event_category,
    event_description, severity, detection_method, threat_score, related_event_ids

`related_log_ids` points at the raw app/network log rows that triggered the event,
`related_event_ids` at other security events (filled by the Correlation Agent).
"""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITIES = ["low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_WEIGHT = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}


def sev_max(*levels: str) -> str:
    valid = [l for l in levels if l in SEV_RANK]
    return max(valid, key=SEV_RANK.get) if valid else "low"


def sev_shift(level: str, delta: int) -> str:
    return SEVERITIES[min(max(SEV_RANK.get(level, 0) + delta, 0), len(SEVERITIES) - 1)]


def sev_at_least(level: str, minimum: str) -> bool:
    return SEV_RANK.get(level, 0) >= SEV_RANK.get(minimum, 0)


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12].upper()}"


@dataclass
class SecurityEventData:
    source_type: str                 # network | application | ml
    agent: str
    source_ip: str
    category: str
    description: str
    severity: str
    ts: float = field(default_factory=time.time)
    detection_method: str = "rule"   # rule | ml
    threat_score: float = 0.0        # 0..1 rule confidence or ML probability
    user_id: int | None = None
    evidence: dict = field(default_factory=dict)
    related_log_ids: list = field(default_factory=list)
    related_event_ids: list = field(default_factory=list)
    origin: str = "live"
    event_id: str = field(default_factory=lambda: new_id("SEC"))
    db_id: int | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = iso(self.ts)
        return d
