"""AGENT 5 — Alert & Response Agent.

* Turns threat detections into alerts (>= ALERT_MIN_SEVERITY), one per incident.
  Further detections for the same incident update that alert (occurrences,
  escalated severity) instead of creating duplicates.
* Stores alert history; acknowledgement / resolution happen through the API
  (see api/routes.py) and are recorded with the analyst's name.
* Queues n8n notifications for critical alerts (and on escalation to critical).
* Proposes response actions. Nothing is executed automatically: blocking an IP
  requires an administrator to approve it (execute_block()).
"""
from __future__ import annotations

import time

import requests

from ..config import SocConfig as C
from ..core.bus import Agent, broadcaster
from ..core.events import new_id, sev_at_least, sev_max
from ..database.db import session_scope
from ..database.models import Alert, Incident, ResponseAction, ThreatDetection
from ..integrations import n8n

PLAYBOOK = {
    "Man-in-the-Middle (suspected)": ["Do not enter credentials until the server key is verified",
                                      "Compare the server fingerprint and check the network path"],
    "Privilege Escalation Attempt": ["Review the account that requested admin pages",
                                     "Confirm that admin routes refused every request"],
    "CSRF Attempt": ["Check where the requests came from",
                     "Confirm that requests without a valid token were refused"],
    "Brute-Force Attack": ["Review targeted accounts and enforce password resets",
                           "Consider MFA for targeted accounts", "Approve an application-layer block of the source IP"],
    "Account Compromise after Brute-Force": ["Immediately revoke the compromised account's sessions",
                                             "Force a password reset and review account activity",
                                             "Approve an application-layer block of the source IP"],
    "Multi-stage Attack (Recon → Exploitation)": ["Treat as an active intrusion attempt; review all requests from the source",
                                                 "Approve an application-layer block of the source IP",
                                                 "Verify input validation on the targeted endpoints"],
    "Web Application Attack": ["Inspect the payload samples and targeted endpoints",
                               "Confirm the requests were rejected by input validation",
                               "Approve an application-layer block of the source IP"],
    "Port Scan": ["Verify that only the intended service ports are exposed",
                  "Watch the source for follow-up application activity"],
    "SYN Flood / Half-open Scan": ["Check host SYN-backlog/SYN-cookie settings", "Consider upstream rate limiting"],
    "Traffic Flood / DoS Attempt": ["Consider rate limiting the source", "Check application latency and error rate"],
    "Unauthorized Access Attempts": ["Review access-control denials for privilege-escalation attempts",
                                     "Check for IDOR probing on object IDs"],
    "Endpoint Enumeration": ["Review probed paths for sensitive endpoints"],
}


class AlertResponseAgent(Agent):
    name_key = "alert_response_agent"
    display_name = "Alert & Response Agent"

    def handle(self, message: dict) -> None:
        if message.get("type") == "detection":
            self.process_detection(message["detection_id"])

    def process_detection(self, detection_id: int) -> int | None:
        with session_scope() as s:
            det = s.get(ThreatDetection, detection_id)
            if det is None or det.incident_id is None:
                return None
            inc = s.get(Incident, det.incident_id)
            if inc is None or inc.status == "resolved":
                return None
            if not sev_at_least(det.severity, C.ALERT_MIN_SEVERITY):
                return None
            alert = inc.alert
            actions = PLAYBOOK.get(det.threat_category, PLAYBOOK.get(inc.category, ["Investigate the source activity"]))
            description = det.explanation.get("summary", "") + "\n" + (inc.explanation or "")
            if det.explanation.get("ml"):
                description += "\n" + det.explanation["ml"]
            created = escalated_to_critical = False
            if alert is None:
                alert = Alert(alert_key=new_id("ALT"), incident_id=inc.id, detection_id=det.id, ts=time.time(),
                              threat_type=det.threat_category, severity=det.severity,
                              title=f"{det.threat_category} from {inc.source_ip}", description=description,
                              source_ip=inc.source_ip, status="new", occurrences=1, risk_score=det.risk_score,
                              recommended_actions=actions)
                s.add(alert)
                s.flush()
                created = True
                escalated_to_critical = det.severity == "critical"
            else:
                if alert.status == "resolved":
                    return alert.id
                before = alert.severity
                alert.severity = sev_max(alert.severity, det.severity)
                alert.occurrences += 1
                alert.detection_id = det.id
                alert.threat_type = det.threat_category
                alert.title = f"{det.threat_category} from {inc.source_ip}"
                alert.description = description
                alert.risk_score = max(alert.risk_score or 0, det.risk_score)
                alert.recommended_actions = actions
                alert.updated_at = time.time()
                escalated_to_critical = before != "critical" and alert.severity == "critical"
            if escalated_to_critical or (created and sev_at_least(alert.severity, C.N8N_MIN_SEVERITY)):
                s.flush()
                n8n.enqueue(s, alert)
            payload = alert.to_dict()
        with self._lock:  # count alerts created/updated as this agent's output
            self.emitted += 1
            self._win_emitted += 1
        broadcaster.emit("alert", payload | {"created": created})
        return payload["id"]


def execute_block(alert_id: int | None, incident_id: int | None, ip: str, approved_by: str, reason: str,
                  unblock: bool = False) -> dict:
    """Administrator-approved response action: application-layer IP block on the target app."""
    with session_scope() as s:
        act = ResponseAction(alert_id=alert_id, incident_id=incident_id, target=ip, approved_by=approved_by,
                             action_type="unblock_ip" if unblock else "block_ip", status="approved", reason=reason[:255])
        s.add(act)
        s.flush()
        act_id = act.id
    headers = {"X-Internal-Key": C.INTERNAL_API_KEY}
    try:
        if unblock:
            r = requests.delete(f"{C.TARGET_URL}/api/internal/blocklist/{ip}", headers=headers, timeout=5)
        else:
            r = requests.post(f"{C.TARGET_URL}/api/internal/blocklist", headers=headers, timeout=5,
                              json={"ip": ip, "reason": reason, "approved_by": approved_by, "action_id": act_id})
        ok, msg = r.ok, f"target app responded HTTP {r.status_code}"
    except requests.RequestException as exc:
        ok, msg = False, f"target app unreachable: {type(exc).__name__}"
    with session_scope() as s:
        act = s.get(ResponseAction, act_id)
        act.status = "executed" if ok else "failed"
        act.result, act.executed_at = msg, time.time()
        out = act.to_dict()
    broadcaster.emit("response_action", out)
    return out
