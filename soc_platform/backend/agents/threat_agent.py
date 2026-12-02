"""AGENT 4 — Threat Detection Agent (machine learning).

Two entry points:
1. Incident evaluation — for every new/changed correlated incident, extract the
   source's behaviour features, run Random Forest (supervised threat class) and
   Isolation Forest (anomaly), and combine with the rule evidence into a risk
   score, final severity, threat category and an explanation.
2. ML sweep — every ML_SWEEP_INTERVAL seconds, score every recently active
   source that has *no* open incident. Sources the models flag become ML-only
   security events (detection_method="ml") sent to the Correlation Agent —
   detections no rule produced.

Rule-based evidence and ML output are stored in separate fields
(rule_category vs ml_class, detection_method) so they are never conflated.
"""
from __future__ import annotations

import time

from sqlalchemy import distinct

from ..config import SocConfig as C
from ..core.bus import Agent, broadcaster
from ..core.events import SEV_WEIGHT, SecurityEventData, sev_max, sev_shift
from ..database.db import session_scope
from ..database.models import AppLog, Incident, NetworkLog, ThreatDetection
from ..ml.features import compute_features, fetch_window, has_activity
from ..ml.model_store import ML_LABELS, ModelStore, explain_text
from .common import persist_event

GENERIC = {"Suspicious Activity", "Anomalous Behaviour (ML)"}


def risk_to_severity(risk: float) -> str:
    return "critical" if risk >= 80 else "high" if risk >= 60 else "medium" if risk >= 35 else "low"


class ThreatDetectionAgent(Agent):
    name_key = "threat_detection_agent"
    display_name = "Threat Detection Agent"
    tick_interval = C.ML_SWEEP_INTERVAL

    def __init__(self, model_store: ModelStore | None = None):
        super().__init__()
        self.models = model_store or ModelStore(C.MODEL_DIR)
        self.alert_agent: Agent | None = None
        self.correlation_agent: Agent | None = None
        self.sweep_cooldown: dict[tuple, float] = {}
        self.sweeps = 0

    def handle(self, message: dict) -> None:
        kind = message.get("type")
        if kind == "incident":
            self.evaluate_incident(message["incident_id"])
        elif kind == "sweep_origin":
            for ip, end_ts in message["sources"].items():
                self.score_source(ip, end_ts, message["origin"])
        elif kind == "reload_models":
            self.models.load()

    # ------------------------------------------------------------ incidents
    def evaluate_incident(self, incident_id: int) -> int | None:
        with session_scope(write=False) as s:
            inc = s.get(Incident, incident_id)
            if inc is None:
                return None
            snapshot = inc.to_dict()
            app_rows, net_rows = fetch_window(s, inc.source_ip, inc.last_seen + 1, C.ML_FEATURE_WINDOW, inc.origin)
        feats = compute_features(app_rows, net_rows, C.ML_FEATURE_WINDOW, C.NET_TARGET_PORT)
        pred = self.models.predict(feats)
        rule_sev = snapshot["severity"]
        rule_weight = SEV_WEIGHT.get(rule_sev, 0.25)
        notes = []

        if pred.get("available"):
            risk = 100 * (0.4 * rule_weight + 0.4 * pred["p_malicious"] + 0.2 * pred["anomaly_score"])
            ml_sev = risk_to_severity(risk)
            if pred["p_malicious"] >= 0.5:
                severity = sev_max(rule_sev, ml_sev)
                method = "rule+ml" if snapshot["correlation_rule"] and not snapshot["correlation_rule"].startswith("ml_") else "ml"
            elif pred["probabilities"].get("benign", 0) >= 0.8 and pred["anomaly_score"] < 0.9 \
                    and rule_sev in ("low", "medium"):
                severity = sev_shift(rule_sev, -1)
                method = "rule"
                notes.append("ML models consider this behaviour benign — possible false positive; severity lowered one level.")
            else:
                severity = rule_sev
                method = "rule"
                notes.append("ML evidence inconclusive; severity follows rule-based correlation.")
            threat_category = snapshot["category"]
            if threat_category in GENERIC and pred["ml_class"] != "benign" and pred["confidence"] >= 0.6:
                threat_category = ML_LABELS[pred["ml_class"]]
            if pred["ml_class"] != "benign" and ML_LABELS[pred["ml_class"]] != threat_category:
                notes.append(f"ML class '{pred['ml_label']}' differs from correlation category '{snapshot['category']}'.")
        else:
            risk = 100 * rule_weight
            severity, method, threat_category = rule_sev, "rule", snapshot["category"]
            notes.append(f"ML unavailable ({pred.get('error')}); rule-based detection only.")

        explanation = {
            "summary": f"{threat_category} from {snapshot['source_ip']}: risk {risk:.0f}/100, severity {severity}.",
            "rule_evidence": snapshot["explanation"],
            "ml": explain_text(pred),
            "top_features": pred.get("top_features", []),
            "notes": notes,
            "risk_formula": "risk = 100 × (0.4·rule_severity_weight + 0.4·P(malicious) + 0.2·anomaly_score)",
        }
        with session_scope() as s:
            det = ThreatDetection(
                incident_id=incident_id, ts=time.time(), source_ip=snapshot["source_ip"],
                threat_category=threat_category, rule_category=snapshot["category"],
                ml_class=pred.get("ml_class"), ml_confidence=pred.get("confidence", 0.0),
                class_probabilities=pred.get("probabilities", {}), anomaly_score=pred.get("anomaly_score", 0.0),
                anomaly_raw=pred.get("anomaly_raw", 0.0), risk_score=risk, severity=severity,
                detection_method=method, features=feats, explanation=explanation,
                model_version=pred.get("model_version"))
            s.add(det)
            inc = s.get(Incident, incident_id)
            inc.risk_score = risk
            s.flush()
            det_id = det.id
            payload = det.to_dict()
        broadcaster.emit("detection", payload)
        if self.alert_agent:
            self.send({"type": "detection", "detection_id": det_id}, to=self.alert_agent)
        return det_id

    # ------------------------------------------------------------ ML-only sweep
    def score_source(self, ip: str, end_ts: float, origin: str) -> SecurityEventData | None:
        with session_scope(write=False) as s:
            app_rows, net_rows = fetch_window(s, ip, end_ts, C.ML_FEATURE_WINDOW, origin)
            has_open = s.query(Incident.id).filter(Incident.source_ip == ip, Incident.origin == origin,
                                                   Incident.status == "open").first() is not None
        feats = compute_features(app_rows, net_rows, C.ML_FEATURE_WINDOW, C.NET_TARGET_PORT)
        if has_open or not has_activity(feats):
            return None
        pred = self.models.predict(feats)
        if not pred.get("available"):
            return None
        flagged_class = pred["ml_class"] != "benign" and pred["confidence"] >= C.ML_SWEEP_PROBA
        flagged_anomaly = pred["anomaly_score"] >= C.ML_SWEEP_ANOMALY and pred["p_malicious"] >= 0.5
        if not (flagged_class or flagged_anomaly):
            return None
        key = (origin, ip)
        if time.time() - self.sweep_cooldown.get(key, 0) < 60:
            return None
        self.sweep_cooldown[key] = time.time()
        category = f"ml_{pred['ml_class']}" if flagged_class else "ml_anomaly"
        ev = SecurityEventData(
            source_type="ml", agent=self.name_key, source_ip=ip, category=category,
            description=(f"ML-only detection: {pred['ml_label']} (p={pred['confidence']:.2f}, "
                         f"anomaly {pred['anomaly_score']:.2f}) — no rule threshold was crossed"),
            severity="high" if pred["confidence"] >= 0.95 else "medium", ts=end_ts, detection_method="ml",
            threat_score=pred["p_malicious"], origin=origin,
            evidence={"probabilities": pred["probabilities"], "anomaly_score": round(pred["anomaly_score"], 4),
                      "top_features": pred["top_features"], "features": feats})
        persist_event(ev)
        broadcaster.emit("security_event", ev.to_dict())
        if self.correlation_agent:
            self.send({"type": "security_event", "event": ev}, to=self.correlation_agent)
        return ev

    def on_tick(self) -> None:
        if not self.models.ready:
            return
        self.sweeps += 1
        now = time.time()
        since = now - C.ML_FEATURE_WINDOW
        with session_scope(write=False) as s:
            ips = {r[0] for r in s.query(distinct(AppLog.source_ip)).filter(AppLog.ts >= since, AppLog.origin == "live")}
            ips |= {r[0] for r in s.query(distinct(NetworkLog.src_ip)).filter(NetworkLog.ts >= since, NetworkLog.origin == "live")}
        for ip in ips:
            if ip:
                self.score_source(ip, now, "live")
