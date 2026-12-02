"""Structured application security log (JSON Lines).

Every line is one event with a stable schema that the SOC platform's
Application Log Collector tails:

    event_id, timestamp (ISO-8601 UTC), ts (epoch), event_type, level,
    user_id, username, source_ip, source_port, method, endpoint, status_code,
    session (hashed prefix), user_agent, description, metadata

Credentials never reach this file: `redact()` strips password/token/secret/
cookie keys recursively and truncates free text.
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SENSITIVE_KEY = re.compile(r"pass(word)?|pwd|token|secret|csrf|authorization|cookie|api[_-]?key|session", re.I)
MAX_TEXT = 200

_lock = threading.Lock()
_path: Path | None = None


def init(path: Path) -> None:
    global _path
    _path = Path(path)
    _path.parent.mkdir(parents=True, exist_ok=True)


def redact(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[depth-limit]"
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:40]:
            out[str(k)[:64]] = "[REDACTED]" if SENSITIVE_KEY.search(str(k)) else redact(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(v, depth + 1) for v in list(value)[:20]]
    if isinstance(value, str):
        return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "…"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:MAX_TEXT]


LEVELS = {
    "login_success": "info", "logout": "info", "user_registered": "info", "profile_updated": "info",
    "password_changed": "notice", "session_created": "info", "session_expired": "info",
    "session_revoked": "notice", "http_request": "debug", "note_created": "info", "note_updated": "info",
    "note_deleted": "info", "form_submitted": "info", "search_performed": "debug",
    "login_failed": "warning", "login_failed_multiple": "warning", "account_locked": "warning",
    "unauthorized_access": "warning", "suspicious_request": "warning", "rate_anomaly": "warning",
    "validation_error": "notice", "not_found": "notice", "app_error": "error", "blocked_request": "warning",
}


def log_event(event_type: str, description: str, *, user_id: int | None = None, username: str | None = None,
              source_ip: str | None = None, source_port: int | None = None, method: str | None = None,
              endpoint: str | None = None, status_code: int | None = None, session: str | None = None,
              user_agent: str | None = None, metadata: dict | None = None) -> dict:
    ts = time.time()
    record = {
        "event_id": f"APP-{uuid.uuid4().hex[:16]}",
        "timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds"),
        "ts": round(ts, 3),
        "event_type": event_type,
        "level": LEVELS.get(event_type, "info"),
        "user_id": user_id,
        "username": (username or None) and redact(username)[:64],
        "source_ip": source_ip,
        "source_port": source_port,
        "method": method,
        "endpoint": endpoint,
        "status_code": status_code,
        "session": session,
        "user_agent": (user_agent or "")[:160] or None,
        "description": redact(description),
        "metadata": redact(metadata or {}),
        "app": "taskflow",
    }
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
    if _path is not None:
        with _lock:
            with _path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
    return record


class TelemetryWriter:
    """Connection-level telemetry from the server socket (fallback network source)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def write(self, record: dict) -> None:
        line = json.dumps(record, separators=(",", ":"))
        with self.lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
