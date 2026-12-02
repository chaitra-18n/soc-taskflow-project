"""n8n integration — durable outbox + background notifier.

Alerts at or above N8N_MIN_SEVERITY create a `notifications` row. A worker
thread POSTs the JSON payload to the n8n webhook with a short timeout and
exponential back-off. If n8n is down, rows stay `pending`/`failed` and the
rest of the platform is unaffected.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time

import requests

from ..config import SocConfig as C
from ..core.bus import broadcaster
from ..core.events import iso
from ..database.db import session_scope
from ..database.models import Alert, Notification

log = logging.getLogger("soc.n8n")
BACKOFF = [0, 5, 30, 120, 600]


def build_payload(alert: Alert) -> dict:
    inc = alert.incident
    return {
        "source": "sentinel-soc",
        "alert_id": alert.alert_key,
        "incident_id": inc.incident_key if inc else None,
        "threat_category": alert.threat_type,
        "severity": alert.severity,
        "source_ip": alert.source_ip,
        "timestamp": iso(alert.ts),
        "risk_score": round(alert.risk_score or 0, 1),
        "title": alert.title,
        "description": alert.description,
        "incident": {
            "category": inc.category if inc else None, "first_seen": iso(inc.first_seen) if inc else None,
            "last_seen": iso(inc.last_seen) if inc else None, "event_count": inc.event_count if inc else 0,
            "event_types": inc.event_types if inc else [], "targets": inc.targets if inc else {},
            "explanation": inc.explanation if inc else "", "campaign_id": inc.campaign_id if inc else None,
        },
        "recommended_actions": alert.recommended_actions or [],
        "dashboard_url": f"{C.SOC_PUBLIC_URL}/alerts?id={alert.id}",
    }


def enqueue(session, alert: Alert) -> Notification:
    status = "pending" if (C.N8N_ENABLED and C.N8N_WEBHOOK_URL) else "disabled"
    n = Notification(alert_id=alert.id, channel="n8n", status=status, payload=build_payload(alert),
                     next_attempt_at=time.time())
    session.add(n)
    return n


def post(url: str, payload: dict, timeout: float) -> tuple[bool, str]:
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if C.N8N_SHARED_SECRET:
        headers["X-Sentinel-Signature"] = hmac.new(C.N8N_SHARED_SECRET.encode(), body, hashlib.sha256).hexdigest()
    try:
        r = requests.post(url, data=body, headers=headers, timeout=timeout)
        if 200 <= r.status_code < 300:
            return True, f"HTTP {r.status_code}"
        return False, f"HTTP {r.status_code}: {r.text[:120]}"
    except requests.RequestException as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:160]}"


class N8nNotifier(threading.Thread):
    def __init__(self):
        super().__init__(name="n8n-notifier", daemon=True)
        self._stop = threading.Event()
        self.last_result: dict = {"ok": None, "message": "no notifications sent yet", "ts": None}

    def stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.wait(2.0):
            try:
                self.flush()
            except Exception:
                log.exception("n8n notifier loop failed")

    def flush(self) -> int:
        now = time.time()
        with session_scope(write=False) as s:
            due = [(n.id, n.payload, n.attempts) for n in s.query(Notification)
                   .filter(Notification.status.in_(["pending", "failed"]), Notification.next_attempt_at <= now,
                           Notification.attempts < C.N8N_MAX_ATTEMPTS).limit(20)]
        sent = 0
        for nid, payload, attempts in due:
            ok, msg = post(C.N8N_WEBHOOK_URL, payload, C.N8N_TIMEOUT)
            with session_scope() as s:
                n = s.get(Notification, nid)
                n.attempts = attempts + 1
                if ok:
                    n.status, n.sent_at, n.last_error = "sent", time.time(), None
                    sent += 1
                else:
                    n.status, n.last_error = "failed", msg
                    n.next_attempt_at = time.time() + BACKOFF[min(n.attempts, len(BACKOFF) - 1)]
                result = n.to_dict()
            self.last_result = {"ok": ok, "message": msg, "ts": time.time()}
            broadcaster.emit("notification", result)
        return sent


def test_connection() -> dict:
    payload = {"source": "sentinel-soc", "test": True, "severity": "critical", "threat_category": "Connectivity Test",
               "source_ip": "0.0.0.0", "timestamp": iso(time.time()), "alert_id": "TEST", "incident_id": "TEST",
               "description": "Test notification from the Sentinel SOC settings page."}
    if not C.N8N_ENABLED:
        return {"ok": False, "message": "n8n integration disabled (N8N_ENABLED=false)"}
    ok, msg = post(C.N8N_WEBHOOK_URL, payload, C.N8N_TIMEOUT)
    return {"ok": ok, "message": msg, "url": C.N8N_WEBHOOK_URL}
