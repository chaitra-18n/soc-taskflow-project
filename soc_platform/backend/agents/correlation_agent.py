"""AGENT 3 — Correlation Agent.

Receives SecurityEvents from the Network, Application and Threat Detection
agents and groups them into incidents:

* Join key: (origin, source_ip). An event joins the source's open incident when
  its event time is within CORRELATION_WINDOW of the incident's last evidence;
  otherwise a new incident starts. One open incident per source → no duplicate
  alerts for the same attack.
* Classification: ordered correlation rules over the *set* of event categories
  and source types (cross-source evidence escalates severity).
* Campaigns: >= CAMPAIGN_MIN_IPS sources with the same incident category in the
  same window are linked under one campaign id (coordinated/distributed attack).
* Timeline: every event is linked to its incident (security_events.incident_id).
"""
from __future__ import annotations

import time
from collections import Counter

from ..config import SocConfig as C
from ..core.bus import Agent, broadcaster
from ..core.events import SecurityEventData, new_id, sev_max, sev_shift
from ..database.db import session_scope
from ..database.models import Incident, SecurityEvent

AUTH = {"repeated_failed_login", "credential_stuffing", "account_lockout"}
NET_VOLUME = {"connection_burst", "repeated_connection_attempts"}
POST_RECON = {"suspicious_api_request", "endpoint_enumeration", "unauthorized_access", "repeated_failed_login",
              "credential_stuffing"}

# (rule name, predicate(types, sources), category, severity floor, explanation)
RULES = [
    ("account_compromise", lambda t, s: "possible_account_compromise" in t,
     "Account Compromise after Brute-Force", "critical",
     "a successful login followed a streak of failed logins from the same source"),
    ("multi_stage_attack", lambda t, s: "port_scan" in t and bool(t & POST_RECON),
     "Multi-stage Attack (Recon → Exploitation)", "high",
     "network reconnaissance (port scan) was followed by application-layer attack activity from the same source"),
    ("brute_force_correlated", lambda t, s: bool(t & AUTH) and bool(t & (NET_VOLUME | {"abnormal_request_rate", "ml_brute_force"})),
     "Brute-Force Attack", "high",
     "repeated authentication failures coincide with abnormal connection/request volume from the same source"),
    ("brute_force", lambda t, s: bool(t & AUTH), "Brute-Force Attack", "medium",
     "repeated authentication failures from one source"),
    ("web_attack", lambda t, s: "suspicious_api_request" in t, "Web Application Attack", "high",
     "attack signatures (injection/traversal/XSS) in API requests"),
    ("mitm", lambda t, s: "mitm_suspected" in t, "Man-in-the-Middle (suspected)", "high",
     "the PQC client rejected the server's identity key"),
    ("privilege_escalation", lambda t, s: "privilege_escalation" in t, "Privilege Escalation Attempt", "high",
     "a normal user repeatedly requested admin-only functions"),
    ("csrf", lambda t, s: "csrf_attack" in t, "CSRF Attempt", "medium",
     "repeated state-changing requests without a valid CSRF token"),
    ("port_scan", lambda t, s: "port_scan" in t or "ml_port_scan" in t, "Port Scan", "medium",
     "one source probed many destination ports"),
    ("syn_flood", lambda t, s: "syn_activity" in t, "SYN Flood / Half-open Scan", "high",
     "many TCP handshakes were started but never completed"),
    ("traffic_flood", lambda t, s: bool(t & {"connection_burst", "abnormal_request_rate", "unusual_traffic_volume", "ml_dos_flood"}),
     "Traffic Flood / DoS Attempt", "medium", "abnormal connection or request volume from one source"),
    ("enumeration", lambda t, s: "endpoint_enumeration" in t, "Endpoint Enumeration", "medium",
     "one source requested many non-existent resources"),
    ("unauthorized_access", lambda t, s: "unauthorized_access" in t or "session_anomaly" in t,
     "Unauthorized Access Attempts", "medium", "repeated access-control violations"),
    ("ml_brute_force", lambda t, s: "ml_brute_force" in t, "Brute-Force Attack", "medium", "ML classifier flagged brute-force behaviour"),
    ("ml_web_attack", lambda t, s: "ml_web_attack" in t, "Web Application Attack", "medium", "ML classifier flagged web-attack behaviour"),
    ("suricata_ids", lambda t, s: "suricata_alert" in t, "IDS Signature Match (Suricata)", "medium",
     "Suricata matched an intrusion-detection signature for this source"),
    ("ml_anomaly", lambda t, s: any(x.startswith("ml_") for x in t), "Anomalous Behaviour (ML)", "low",
     "machine-learning models flagged behaviour that no rule matched"),
]
DEFAULT_RULE = ("generic", "Suspicious Activity", "low", "suspicious activity from one source")


def classify(types: set[str], sources: set[str]):
    for name, pred, category, floor, why in RULES:
        if pred(types, sources):
            return name, category, floor, why
    return DEFAULT_RULE


class CorrelationAgent(Agent):
    name_key = "correlation_agent"
    display_name = "Correlation Agent"
    tick_interval = 10

    def __init__(self):
        super().__init__()
        self.threat_agent: Agent | None = None
        self.open: dict[tuple, int] = {}  # (origin, ip) -> incident id

    def on_start(self) -> None:
        cutoff = time.time() - C.CORRELATION_WINDOW
        with session_scope(write=False) as s:
            for inc in s.query(Incident).filter(Incident.status == "open", Incident.updated_at >= cutoff):
                self.open[(inc.origin, inc.source_ip)] = inc.id

    def handle(self, message: dict) -> None:
        if message.get("type") == "incident_closed":
            self.open = {k: v for k, v in self.open.items() if v != message["incident_id"]}
            return
        self.correlate(message["event"])

    # ------------------------------------------------------------------ core
    def correlate(self, ev: SecurityEventData) -> int:
        key = (ev.origin, ev.source_ip)
        now = time.time()
        with session_scope() as s:
            inc = s.get(Incident, self.open[key]) if key in self.open else None
            if inc is not None and (inc.status != "open" or ev.ts - inc.last_seen > C.CORRELATION_WINDOW):
                inc = None
            is_new = inc is None
            if is_new:
                inc = Incident(incident_key=new_id("INC"), source_ip=ev.source_ip, origin=ev.origin,
                               category="Suspicious Activity", title="", severity=ev.severity, status="open",
                               first_seen=ev.ts, last_seen=ev.ts, event_types=[], targets={}, created_at=now)
                s.add(inc)
                s.flush()
                self.open[key] = inc.id
            row = s.get(SecurityEvent, ev.db_id) if ev.db_id else None
            prior_events = list(inc.events) if not is_new else []
            if row is not None:
                row.incident_id = inc.id
                row.related_event_ids = [e.event_id for e in prior_events[-20:]]
            prev = (inc.category, inc.severity, tuple(sorted(inc.event_types or [])))

            events = prior_events + ([row] if row is not None else [])
            types = {e.category for e in events}
            sources = {e.source_type for e in events}
            rule, category, floor, why = classify(types, sources)
            max_ev = sev_max(*[e.severity for e in events])
            severity = sev_max(max_ev, floor)
            cross_source = "network" in sources and "application" in sources
            if cross_source:
                severity = sev_max(severity, sev_shift(max_ev, +1))

            inc.first_seen = min(inc.first_seen, ev.ts)
            inc.last_seen = max(inc.last_seen, ev.ts)
            inc.event_count = len(events)
            inc.network_event_count = sum(1 for e in events if e.source_type == "network")
            inc.app_event_count = sum(1 for e in events if e.source_type == "application")
            inc.event_types = sorted(types)
            inc.category, inc.correlation_rule = category, rule
            inc.severity = sev_max(inc.severity if not is_new else "low", severity)
            inc.targets = self._targets(events)
            inc.title = f"{category} from {ev.source_ip}"
            inc.explanation = self._explain(inc, events, why, cross_source)
            inc.updated_at = now

            campaign_changed = self._campaign(s, inc)
            changed = is_new or prev != (inc.category, inc.severity, tuple(sorted(inc.event_types))) or campaign_changed
            payload = inc.to_dict()
            inc_id = inc.id

        broadcaster.emit("incident", payload | {"is_new": is_new})
        # Re-evaluate threats on material change, and periodically while evidence accumulates.
        if self.threat_agent and (changed or payload["event_count"] % 10 == 0):
            self.send({"type": "incident", "incident_id": inc_id, "reason": "new" if is_new else "updated"},
                      to=self.threat_agent)
        return inc_id

    def _campaign(self, s, inc: Incident) -> bool:
        peers = (s.query(Incident).filter(Incident.status == "open", Incident.origin == inc.origin,
                                          Incident.category == inc.category, Incident.id != inc.id,
                                          Incident.last_seen >= inc.last_seen - C.CORRELATION_WINDOW).all())
        ips = {p.source_ip for p in peers} | {inc.source_ip}
        if len(ips) < C.CAMPAIGN_MIN_IPS:
            return False
        cid = next((p.campaign_id for p in peers if p.campaign_id), None) or inc.campaign_id or new_id("CMP")
        changed = inc.campaign_id != cid
        for p in peers + [inc]:
            if p.campaign_id != cid:
                p.campaign_id = cid
                p.severity = sev_shift(p.severity, +1)
                p.explanation = (p.explanation or "") + (
                    f"\nCoordinated activity: {len(ips)} sources show the same pattern ({inc.category}) "
                    f"within {C.CORRELATION_WINDOW}s — campaign {cid}.")
        return changed

    @staticmethod
    def _targets(events) -> dict:
        users, endpoints, ports = Counter(), Counter(), set()
        for e in events:
            ev = e.evidence or {}
            for u, c in (ev.get("usernames") or {}).items() if isinstance(ev.get("usernames"), dict) else []:
                users[u] += c
            if isinstance(ev.get("usernames"), list):
                users.update(ev["usernames"])
            if ev.get("username"):
                users[ev["username"]] += 1
            for k in ("endpoints",):
                if isinstance(ev.get(k), dict):
                    endpoints.update({p: c for p, c in ev[k].items() if p})
            for k in ("ports_sample", "ports"):
                if isinstance(ev.get(k), list):
                    ports.update(ev[k])
            if isinstance(ev.get("dst_ports"), dict):
                ports.update(int(p) for p in ev["dst_ports"] if str(p).isdigit())
        return {"usernames": [u for u, _ in users.most_common(10)],
                "endpoints": [p for p, _ in endpoints.most_common(10)], "ports": sorted(ports)[:30]}

    @staticmethod
    def _explain(inc: Incident, events, why: str, cross: bool) -> str:
        span = max(inc.last_seen - inc.first_seen, 0)
        by_agent: dict[str, list] = {}
        for e in events:
            by_agent.setdefault(e.agent, []).append(e)
        lines = [f"Correlated {inc.app_event_count} application, {inc.network_event_count} network and "
                 f"{len(events) - inc.app_event_count - inc.network_event_count} ML event(s) from {inc.source_ip} "
                 f"over {span:.0f}s."]
        names = {"network_agent": "Network Agent", "application_agent": "Application Agent",
                 "threat_detection_agent": "Threat Detection Agent (ML)"}
        for agent, evs in by_agent.items():
            latest = {}
            for e in evs:
                latest[e.category] = e
            lines.append(f"{names.get(agent, agent)}: " + "; ".join(e.description for e in latest.values()))
        lines.append(f"Rule '{inc.correlation_rule}': {why} → {inc.category}."
                     + (" Evidence from both network and application layers raised the severity." if cross else ""))
        return "\n".join(lines)

    def on_tick(self) -> None:
        """Close incidents with no new evidence for a full correlation window."""
        cutoff = time.time() - C.CORRELATION_WINDOW
        closed = []
        with session_scope() as s:
            for key, iid in list(self.open.items()):
                inc = s.get(Incident, iid)
                if inc is None or inc.status != "open":
                    self.open.pop(key, None)
                elif inc.updated_at < cutoff:
                    inc.status = "closed"
                    closed.append(inc.to_dict())
                    self.open.pop(key, None)
        for c in closed:
            broadcaster.emit("incident", c)
