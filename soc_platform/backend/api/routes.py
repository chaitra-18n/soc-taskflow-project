"""SOC REST API. Every number returned is computed from the database."""
from __future__ import annotations

import hmac
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

from flask import Blueprint, g, jsonify, request
from sqlalchemy import Integer, cast, func, or_
from werkzeug.utils import secure_filename

from ..agents.alert_agent import execute_block
from ..config import UPLOAD_DIR, SocConfig as C
from ..core.events import SEV_RANK, sev_max
from ..core.pipeline import get_pipeline
from ..database.db import session_scope
from ..database.models import (AgentHistory, Alert, AppLog, Incident, MLModel, NetworkLog, Notification, ResponseAction,
                               SecurityEvent, SimSession, ThreatDetection, UploadJob)
from ..integrations import n8n
from ..preprocessing import upload_parser
from .auth import admin_required, login_required

bp = Blueprint("soc_api", __name__, url_prefix="/api")
RANGES = {"15m": 900, "1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
BUCKETS = {"15m": 30, "1h": 60, "6h": 600, "24h": 1800, "7d": 6 * 3600, "30d": 86400}
ALLOWED_EXT = {"csv", "json", "jsonl", "ndjson", "txt", "log"}


def _range():
    key = request.args.get("range", "1h")
    if key == "all":
        return 0.0, 86400, key
    return time.time() - RANGES.get(key, 3600), BUCKETS.get(key, 60), key


def _page():
    limit = min(max(request.args.get("limit", 100, type=int), 1), 1000)
    offset = max(request.args.get("offset", 0, type=int), 0)
    return limit, offset


def _series(s, ts_col, since, bucket, *filters):
    b = (cast(ts_col, Integer) / bucket).label("b")
    rows = s.query(b, func.count()).filter(ts_col >= since, *filters).group_by(b).order_by(b).all()
    return [{"t": int(k) * bucket, "count": c} for k, c in rows]


def _origin_filter(model, col="origin"):
    origin = request.args.get("origin")
    if origin:
        return [getattr(model, col) == origin]
    return []


def _incident_effective_severity(inc: Incident) -> str:
    det = inc.detections[-1] if inc.detections else None
    return sev_max(inc.severity, det.severity) if det else inc.severity


# ===================================================================== overview
@bp.get("/stats/overview")
@login_required
def overview():
    p = get_pipeline()
    with session_scope(write=False) as s:
        net_total = s.query(func.count(NetworkLog.id)).scalar()
        app_total = s.query(func.count(AppLog.id)).scalar()
        sec_total = s.query(func.count(SecurityEvent.id)).scalar()
        incidents = s.query(Incident).order_by(Incident.last_seen.desc()).all()
        sev = Counter(_incident_effective_severity(i) for i in incidents)
        recent = [i.to_dict() | {"effective_severity": _incident_effective_severity(i),
                                 "alert_status": i.alert.status if i.alert else None} for i in incidents[:8]]
        alerts_open = s.query(func.count(Alert.id)).filter(Alert.status != "resolved").scalar()
        detections = s.query(func.count(ThreatDetection.id)).scalar()
        ml_only = s.query(func.count(SecurityEvent.id)).filter(SecurityEvent.detection_method == "ml").scalar()
        last5 = time.time() - 300
        eps = {"app": s.query(func.count(AppLog.id)).filter(AppLog.ingested_at >= last5).scalar() / 300,
               "net": s.query(func.count(NetworkLog.id)).filter(NetworkLog.ingested_at >= last5).scalar() / 300}
    agents = [a.snapshot() for a in p.agents]
    return jsonify(
        total_network_events=net_total, total_application_events=app_total,
        total_events_processed=net_total + app_total, total_security_events=sec_total,
        total_threats_detected=len(incidents), threat_detections=detections, ml_only_events=ml_only,
        severity={k: sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
        open_alerts=alerts_open, active_agents=sum(1 for a in agents if a["state"] not in ("stopped", "error")),
        agents=agents, recent_incidents=recent, events_per_second=eps,
        capture_mode=p.capture_mode, capture_note=p.capture_note, models_ready=p.threat_agent.models.ready,
        generated_at=time.time())


# ===================================================================== application monitoring
@bp.get("/application/summary")
@login_required
def application_summary():
    since, bucket, key = _range()
    of = _origin_filter(AppLog)
    with session_scope(write=False) as s:
        by_type = dict(s.query(AppLog.event_type, func.count()).filter(AppLog.ts >= since, *of)
                       .group_by(AppLog.event_type).all())
        top_ips = s.query(AppLog.source_ip, func.count().label("c")).filter(AppLog.ts >= since, *of) \
            .group_by(AppLog.source_ip).order_by(func.count().desc()).limit(10).all()
        failed_by_ip = s.query(AppLog.source_ip, func.count()).filter(AppLog.ts >= since, AppLog.event_type == "login_failed", *of) \
            .group_by(AppLog.source_ip).order_by(func.count().desc()).limit(10).all()
        top_endpoints = s.query(AppLog.endpoint, func.count()).filter(AppLog.ts >= since, AppLog.event_type == "http_request", *of) \
            .group_by(AppLog.endpoint).order_by(func.count().desc()).limit(10).all()
        series = {
            "login_success": _series(s, AppLog.ts, since, bucket, AppLog.event_type == "login_success", *of),
            "login_failed": _series(s, AppLog.ts, since, bucket, AppLog.event_type == "login_failed", *of),
            "api_requests": _series(s, AppLog.ts, since, bucket, AppLog.event_type == "http_request", *of),
            "suspicious": _series(s, AppLog.ts, since, bucket, AppLog.event_type.in_(
                ["suspicious_request", "unauthorized_access", "blocked_request"]), *of),
        }
        sus = s.query(SecurityEvent).filter(SecurityEvent.source_type == "application", SecurityEvent.ts >= since) \
            .order_by(SecurityEvent.ts.desc()).limit(50).all()
        sus_list = [e.to_dict() for e in sus]
    return jsonify(
        range=key, bucket=bucket, by_type=by_type,
        totals={"activities": sum(by_type.values()),
                "login_attempts": by_type.get("login_success", 0) + by_type.get("login_failed", 0),
                "login_success": by_type.get("login_success", 0), "login_failed": by_type.get("login_failed", 0),
                "api_requests": by_type.get("http_request", 0),
                "suspicious": by_type.get("suspicious_request", 0) + by_type.get("unauthorized_access", 0)
                + by_type.get("blocked_request", 0),
                "errors": by_type.get("app_error", 0), "registrations": by_type.get("user_registered", 0),
                "profile_updates": by_type.get("profile_updated", 0)},
        top_ips=[{"ip": i, "count": c} for i, c in top_ips],
        failed_by_ip=[{"ip": i, "count": c} for i, c in failed_by_ip],
        top_endpoints=[{"endpoint": e, "count": c} for e, c in top_endpoints],
        series=series, suspicious_activities=sus_list)


@bp.get("/application/logs")
@login_required
def application_logs():
    limit, offset = _page()
    with session_scope(write=False) as s:
        q = s.query(AppLog)
        if request.args.get("event_type"):
            q = q.filter(AppLog.event_type.in_(request.args["event_type"].split(",")))
        if request.args.get("ip"):
            q = q.filter(AppLog.source_ip == request.args["ip"])
        if request.args.get("q"):
            like = f"%{request.args['q'][:80]}%"
            q = q.filter(or_(AppLog.description.ilike(like), AppLog.endpoint.ilike(like), AppLog.username.ilike(like)))
        if request.args.get("hide_requests") == "1":
            q = q.filter(AppLog.event_type != "http_request")
        for f in _origin_filter(AppLog):
            q = q.filter(f)
        total = q.count()
        rows = q.order_by(AppLog.ts.desc()).offset(offset).limit(limit).all()
        return jsonify(total=total, items=[r.to_dict() for r in rows])


# ===================================================================== network monitoring
@bp.get("/network/summary")
@login_required
def network_summary():
    since, bucket, key = _range()
    of = _origin_filter(NetworkLog)
    with session_scope(write=False) as s:
        base = [NetworkLog.ts >= since, *of]
        total = s.query(func.count(NetworkLog.id)).filter(*base).scalar()
        protocols = dict(s.query(NetworkLog.protocol, func.count()).filter(*base).group_by(NetworkLog.protocol).all())
        statuses = dict(s.query(NetworkLog.status, func.count()).filter(*base).group_by(NetworkLog.status).all())
        sources = dict(s.query(NetworkLog.capture_source, func.count()).filter(*base).group_by(NetworkLog.capture_source).all())
        top_src = s.query(NetworkLog.src_ip, func.count(), func.count(func.distinct(NetworkLog.dst_port)), func.sum(NetworkLog.bytes)) \
            .filter(*base).group_by(NetworkLog.src_ip).order_by(func.count().desc()).limit(10).all()
        top_dst = s.query(NetworkLog.dst_ip, func.count()).filter(*base).group_by(NetworkLog.dst_ip) \
            .order_by(func.count().desc()).limit(10).all()
        top_ports = s.query(NetworkLog.dst_port, func.count()).filter(*base).group_by(NetworkLog.dst_port) \
            .order_by(func.count().desc()).limit(12).all()
        series = {"connections": _series(s, NetworkLog.ts, since, bucket, *of),
                  "failed": _series(s, NetworkLog.ts, since, bucket, NetworkLog.status.in_(["rejected", "reset", "half_open"]), *of)}
        flagged_ips = {r[0] for r in s.query(SecurityEvent.source_ip).filter(SecurityEvent.source_type == "network",
                                                                           SecurityEvent.ts >= since).distinct()}
        suspicious = s.query(NetworkLog).filter(*base, or_(NetworkLog.status.in_(["rejected", "half_open", "reset"]),
                                                           NetworkLog.src_ip.in_(flagged_ips or {""}))) \
            .order_by(NetworkLog.ts.desc()).limit(100).all()
        patterns = s.query(SecurityEvent).filter(SecurityEvent.source_type == "network", SecurityEvent.ts >= since) \
            .order_by(SecurityEvent.ts.desc()).limit(50).all()
        return jsonify(
            range=key, bucket=bucket, total=total, protocols=protocols, statuses=statuses, capture_sources=sources,
            top_sources=[{"ip": i, "connections": c, "distinct_ports": p, "bytes": int(b or 0)} for i, c, p, b in top_src],
            top_destinations=[{"ip": i, "count": c} for i, c in top_dst],
            top_ports=[{"port": p, "count": c} for p, c in top_ports], series=series,
            suspicious_connections=[r.to_dict() for r in suspicious], detected_patterns=[e.to_dict() for e in patterns],
            capture=get_pipeline().collectors_info())


@bp.get("/network/logs")
@login_required
def network_logs():
    limit, offset = _page()
    with session_scope(write=False) as s:
        q = s.query(NetworkLog)
        if request.args.get("ip"):
            q = q.filter(or_(NetworkLog.src_ip == request.args["ip"], NetworkLog.dst_ip == request.args["ip"]))
        if request.args.get("status"):
            q = q.filter(NetworkLog.status.in_(request.args["status"].split(",")))
        if request.args.get("protocol"):
            q = q.filter(NetworkLog.protocol == request.args["protocol"].upper())
        if request.args.get("port", type=int):
            q = q.filter(NetworkLog.dst_port == request.args.get("port", type=int))
        for f in _origin_filter(NetworkLog):
            q = q.filter(f)
        total = q.count()
        rows = q.order_by(NetworkLog.ts.desc()).offset(offset).limit(limit).all()
        return jsonify(total=total, items=[r.to_dict() for r in rows])


# ===================================================================== security events
@bp.get("/events")
@login_required
def security_events():
    limit, offset = _page()
    with session_scope(write=False) as s:
        q = s.query(SecurityEvent)
        for arg, col in (("source_type", SecurityEvent.source_type), ("severity", SecurityEvent.severity),
                         ("category", SecurityEvent.category), ("ip", SecurityEvent.source_ip),
                         ("method", SecurityEvent.detection_method)):
            if request.args.get(arg):
                q = q.filter(col.in_(request.args[arg].split(",")))
        total = q.count()
        rows = q.order_by(SecurityEvent.ts.desc()).offset(offset).limit(limit).all()
        return jsonify(total=total, items=[r.to_dict() for r in rows])


# ===================================================================== agents
@bp.get("/agents")
@login_required
def agents():
    p = get_pipeline()
    since = time.time() - 1800
    with session_scope(write=False) as s:
        hist = defaultdict(list)
        for h in s.query(AgentHistory).filter(AgentHistory.ts >= since).order_by(AgentHistory.ts):
            hist[h.agent].append(h.to_dict())
    return jsonify(agents=[a.snapshot() | {"history": hist.get(a.name_key, [])[-120:]} for a in p.agents],
                   collectors=p.collectors_info(),
                   notifier={"alive": p.notifier.is_alive(), "last_result": p.notifier.last_result},
                   models={"ready": p.threat_agent.models.ready, "error": p.threat_agent.models.error,
                           "version": p.threat_agent.models.meta.get("version"), "sweeps": p.threat_agent.sweeps})


@bp.post("/agents/<name>/<action>")
@admin_required
def agent_control(name: str, action: str):
    agent = next((a for a in get_pipeline().agents if a.name_key == name), None)
    if agent is None or action not in ("pause", "resume"):
        return jsonify(error="Unknown agent or action"), 404
    (agent.paused.set if action == "pause" else agent.paused.clear)()
    return jsonify(agent=agent.snapshot())


# ===================================================================== correlation
@bp.get("/incidents")
@login_required
def incidents():
    limit, offset = _page()
    with session_scope(write=False) as s:
        q = s.query(Incident)
        if request.args.get("status"):
            q = q.filter(Incident.status.in_(request.args["status"].split(",")))
        if request.args.get("ip"):
            q = q.filter(Incident.source_ip == request.args["ip"])
        if request.args.get("campaign"):
            q = q.filter(Incident.campaign_id == request.args["campaign"])
        total = q.count()
        rows = q.order_by(Incident.last_seen.desc()).offset(offset).limit(limit).all()
        items = []
        for i in rows:
            det = i.detections[-1] if i.detections else None
            items.append(i.to_dict() | {"effective_severity": _incident_effective_severity(i),
                                        "alert": i.alert.to_dict() if i.alert else None,
                                        "latest_detection": det.to_dict() if det else None})
        sev = request.args.get("severity")
        if sev:
            items = [x for x in items if x["effective_severity"] in sev.split(",")]
        return jsonify(total=total, items=items)


@bp.get("/incidents/<int:incident_id>")
@login_required
def incident_detail(incident_id: int):
    with session_scope(write=False) as s:
        inc = s.get(Incident, incident_id)
        if inc is None:
            return jsonify(error="Not found"), 404
        events = [e.to_dict() for e in inc.events]
        app_ids = [lid for e in inc.events if e.source_type == "application" for lid in (e.related_log_ids or [])]
        net_ids = [lid for e in inc.events if e.source_type == "network" for lid in (e.related_log_ids or [])]
        app_logs = [r.to_dict() for r in s.query(AppLog).filter(AppLog.id.in_(set(app_ids[-300:]))).order_by(AppLog.ts).limit(150)]
        net_logs = [r.to_dict() for r in s.query(NetworkLog).filter(NetworkLog.id.in_(set(net_ids[-300:]))).order_by(NetworkLog.ts).limit(150)]
        detections = [d.to_dict() for d in inc.detections]
        alert = inc.alert.to_dict() if inc.alert else None
        notifications = [n.to_dict() for n in inc.alert.notifications] if inc.alert else []
        actions = [a.to_dict() for a in s.query(ResponseAction).filter(ResponseAction.incident_id == inc.id)]
        timeline = sorted(
            [{"ts": e["ts"], "kind": "security_event", "source": e["source_type"], "title": e["category"],
              "detail": e["description"], "severity": e["severity"], "method": e["detection_method"]} for e in events]
            + [{"ts": d["ts"], "kind": "detection", "source": "threat_detection", "title": d["threat_category"],
                "detail": d["explanation"].get("summary", ""), "severity": d["severity"], "method": d["detection_method"]}
               for d in detections]
            + ([{"ts": alert["ts"], "kind": "alert", "source": "alert_response", "title": f"Alert {alert['alert_key']} raised",
                 "detail": alert["title"], "severity": alert["severity"], "method": None}] if alert else [])
            + ([{"ts": alert["acknowledged_at"], "kind": "alert", "source": "analyst",
                 "title": f"Acknowledged by {alert['acknowledged_by']}", "detail": "", "severity": None, "method": None}]
               if alert and alert["acknowledged_at"] else [])
            + ([{"ts": alert["resolved_at"], "kind": "alert", "source": "analyst",
                 "title": f"Resolved by {alert['resolved_by']}", "detail": alert["resolution_note"] or "", "severity": None,
                 "method": None}] if alert and alert["resolved_at"] else []),
            key=lambda x: x["ts"] or 0)
        peers = []
        if inc.campaign_id:
            peers = [p.to_dict() for p in s.query(Incident).filter(Incident.campaign_id == inc.campaign_id, Incident.id != inc.id)]
        return jsonify(incident=inc.to_dict() | {"effective_severity": _incident_effective_severity(inc)},
                       events=events, application_logs=app_logs, network_logs=net_logs, detections=detections,
                       alert=alert, notifications=notifications, response_actions=actions, timeline=timeline,
                       campaign_peers=peers)


@bp.get("/correlation/graph")
@login_required
def correlation_graph():
    since, _, _ = _range()
    with session_scope(write=False) as s:
        incs = s.query(Incident).filter(Incident.last_seen >= since).order_by(Incident.last_seen.desc()).limit(25).all()
        nodes, links, seen = [], [], set()

        def node(nid, label, kind, **extra):
            if nid not in seen:
                seen.add(nid)
                nodes.append({"id": nid, "label": label, "kind": kind} | extra)

        for i in incs:
            ip_id = f"ip:{i.source_ip}"
            node(ip_id, i.source_ip, "ip", severity=_incident_effective_severity(i))
            inc_id = f"inc:{i.id}"
            node(inc_id, i.incident_key, "incident", category=i.category, severity=_incident_effective_severity(i),
                 incident_id=i.id)
            links.append({"source": ip_id, "target": inc_id, "kind": "origin"})
            t = i.targets or {}
            for u in (t.get("usernames") or [])[:5]:
                node(f"user:{u}", u, "account")
                links.append({"source": inc_id, "target": f"user:{u}", "kind": "targets"})
            for e in (t.get("endpoints") or [])[:4]:
                node(f"ep:{e}", e, "endpoint")
                links.append({"source": inc_id, "target": f"ep:{e}", "kind": "targets"})
            ports = t.get("ports") or []
            if ports:
                label = f"{len(ports)} ports" if len(ports) > 3 else ", ".join(map(str, ports))
                node(f"ports:{i.id}", label, "ports")
                links.append({"source": inc_id, "target": f"ports:{i.id}", "kind": "targets"})
            if i.campaign_id:
                node(f"cmp:{i.campaign_id}", i.campaign_id, "campaign")
                links.append({"source": inc_id, "target": f"cmp:{i.campaign_id}", "kind": "campaign"})
        return jsonify(nodes=nodes, links=links)


# ===================================================================== threats
@bp.get("/detections")
@login_required
def detections():
    limit, offset = _page()
    with session_scope(write=False) as s:
        q = s.query(ThreatDetection)
        if request.args.get("latest") == "1":
            sub = s.query(func.max(ThreatDetection.id)).group_by(ThreatDetection.incident_id)
            q = q.filter(ThreatDetection.id.in_(sub))
        if request.args.get("severity"):
            q = q.filter(ThreatDetection.severity.in_(request.args["severity"].split(",")))
        if request.args.get("method"):
            q = q.filter(ThreatDetection.detection_method.in_(request.args["method"].split(",")))
        total = q.count()
        rows = q.order_by(ThreatDetection.ts.desc()).offset(offset).limit(limit).all()
        items = [d.to_dict() | {"incident_key": d.incident.incident_key if d.incident else None} for d in rows]
        return jsonify(total=total, items=items)


@bp.get("/ml/models")
@login_required
def ml_models():
    store = get_pipeline().threat_agent.models
    with session_scope(write=False) as s:
        rows = [m.to_dict() for m in s.query(MLModel).order_by(MLModel.trained_at.desc()).limit(20)]
    return jsonify(ready=store.ready, error=store.error, metadata={k: v for k, v in store.meta.items()
                                                                   if k not in ("iforest_benign_scores",)},
                   registry=rows, training=_training_state)


_training_state = {"running": False, "last": None}


@bp.post("/ml/retrain")
@admin_required
def ml_retrain():
    if _training_state["running"]:
        return jsonify(error="Training already running"), 409

    def run():
        from ..ml.train import train
        _training_state["running"] = True
        try:
            _training_state["last"] = {"ok": True, "result": train(verbose=False), "ts": time.time()}
            get_pipeline().threat_agent.submit({"type": "reload_models"})
        except Exception as exc:
            _training_state["last"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "ts": time.time()}
        finally:
            _training_state["running"] = False

    threading.Thread(target=run, daemon=True).start()
    return jsonify(started=True), 202


# ===================================================================== alerts
@bp.get("/alerts")
@login_required
def alerts():
    limit, offset = _page()
    with session_scope(write=False) as s:
        q = s.query(Alert)
        if request.args.get("status"):
            q = q.filter(Alert.status.in_(request.args["status"].split(",")))
        if request.args.get("severity"):
            q = q.filter(Alert.severity.in_(request.args["severity"].split(",")))
        total = q.count()
        rows = q.order_by(Alert.updated_at.desc()).offset(offset).limit(limit).all()
        counts = dict(s.query(Alert.status, func.count()).group_by(Alert.status).all())
        return jsonify(total=total, counts=counts, items=[a.to_dict() for a in rows])


@bp.get("/alerts/<int:alert_id>")
@login_required
def alert_detail(alert_id: int):
    with session_scope(write=False) as s:
        a = s.get(Alert, alert_id)
        if a is None:
            return jsonify(error="Not found"), 404
        det = s.get(ThreatDetection, a.detection_id) if a.detection_id else None
        return jsonify(alert=a.to_dict(), incident=a.incident.to_dict(), detection=det.to_dict() if det else None,
                       notifications=[n.to_dict() for n in a.notifications],
                       response_actions=[r.to_dict() for r in s.query(ResponseAction).filter_by(alert_id=a.id)])


def _transition(alert_id: int, to: str):
    data = request.get_json(silent=True) or {}
    with session_scope() as s:
        a = s.get(Alert, alert_id)
        if a is None:
            return None, (jsonify(error="Not found"), 404)
        if a.status == "resolved":
            return None, (jsonify(error="Alert already resolved"), 409)
        now = time.time()
        if to == "acknowledged":
            if a.status != "new":
                return None, (jsonify(error="Only new alerts can be acknowledged"), 409)
            a.status, a.acknowledged_by, a.acknowledged_at = "acknowledged", g.user["username"], now
        else:
            note = str(data.get("note", "")).strip()[:500]
            if len(note) < 3:
                return None, (jsonify(error="A resolution note is required"), 400)
            if not a.acknowledged_at:
                a.acknowledged_by, a.acknowledged_at = g.user["username"], now
            a.status, a.resolved_by, a.resolved_at, a.resolution_note = "resolved", g.user["username"], now, note
            a.false_positive = bool(data.get("false_positive"))
            a.incident.status = "resolved"
        a.updated_at = now
        out = a.to_dict()
    return out, None


@bp.post("/alerts/<int:alert_id>/acknowledge")
@login_required
def acknowledge(alert_id: int):
    out, err = _transition(alert_id, "acknowledged")
    if err:
        return err
    from ..core.bus import broadcaster
    broadcaster.emit("alert", out)
    return jsonify(alert=out)


@bp.post("/alerts/<int:alert_id>/resolve")
@login_required
def resolve(alert_id: int):
    out, err = _transition(alert_id, "resolved")
    if err:
        return err
    get_pipeline().correlation_agent.submit({"type": "incident_closed", "incident_id": out["incident_id"]})
    from ..core.bus import broadcaster
    broadcaster.emit("alert", out)
    return jsonify(alert=out)


@bp.post("/alerts/<int:alert_id>/respond")
@admin_required
def respond(alert_id: int):
    data = request.get_json(silent=True) or {}
    action = data.get("action", "block_ip")
    if action not in ("block_ip", "unblock_ip") or not data.get("confirm"):
        return jsonify(error="Explicit administrator confirmation (confirm=true) is required"), 400
    with session_scope(write=False) as s:
        a = s.get(Alert, alert_id)
        if a is None:
            return jsonify(error="Not found"), 404
        ip, inc_id = a.source_ip, a.incident_id
    result = execute_block(alert_id, inc_id, ip, g.user["username"],
                           str(data.get("reason") or f"Approved response to alert {alert_id}"),
                           unblock=action == "unblock_ip")
    return jsonify(action=result), (200 if result["status"] == "executed" else 502)


@bp.get("/response/actions")
@login_required
def response_actions():
    with session_scope(write=False) as s:
        rows = s.query(ResponseAction).order_by(ResponseAction.created_at.desc()).limit(200).all()
        return jsonify(items=[r.to_dict() for r in rows])


# ===================================================================== analytics
@bp.get("/analytics")
@login_required
def analytics():
    since, bucket, key = _range()
    with session_scope(write=False) as s:
        net_series = _series(s, NetworkLog.ts, since, bucket)
        app_series = _series(s, AppLog.ts, since, bucket)
        sec_series = _series(s, SecurityEvent.ts, since, bucket)
        incs = s.query(Incident).filter(Incident.last_seen >= since).all()
        threat_dist = Counter(i.category for i in incs)
        sev_dist = Counter(_incident_effective_severity(i) for i in incs)
        cats = dict(s.query(SecurityEvent.category, func.count()).filter(SecurityEvent.ts >= since)
                    .group_by(SecurityEvent.category).all())
        methods_ev = dict(s.query(SecurityEvent.detection_method, func.count()).filter(SecurityEvent.ts >= since)
                          .group_by(SecurityEvent.detection_method).all())
        methods_det = dict(s.query(ThreatDetection.detection_method, func.count()).filter(ThreatDetection.ts >= since)
                           .group_by(ThreatDetection.detection_method).all())
        ml_classes = dict(s.query(ThreatDetection.ml_class, func.count()).filter(ThreatDetection.ts >= since)
                          .group_by(ThreatDetection.ml_class).all())
        alert_status = dict(s.query(Alert.status, func.count()).filter(Alert.ts >= since).group_by(Alert.status).all())
        fp = s.query(func.count(Alert.id)).filter(Alert.ts >= since, Alert.false_positive.is_(True)).scalar()
        ip_counts = Counter()
        for ip, c in s.query(NetworkLog.src_ip, func.count()).filter(NetworkLog.ts >= since).group_by(NetworkLog.src_ip):
            ip_counts[ip] += c
        for ip, c in s.query(AppLog.source_ip, func.count()).filter(AppLog.ts >= since).group_by(AppLog.source_ip):
            ip_counts[ip] += c
        avg_risk = s.query(func.avg(ThreatDetection.risk_score)).filter(ThreatDetection.ts >= since).scalar() or 0
        mttr_rows = s.query(Alert.ts, Alert.acknowledged_at, Alert.resolved_at).filter(Alert.ts >= since).all()
    ack = [a - t for t, a, _ in mttr_rows if a]
    res = [r - t for t, _, r in mttr_rows if r]
    return jsonify(
        range=key, bucket=bucket, network_series=net_series, application_series=app_series,
        security_event_series=sec_series, threat_distribution=dict(threat_dist),
        severity_distribution={k: sev_dist.get(k, 0) for k in ("critical", "high", "medium", "low")},
        attack_categories=cats, most_active_ips=[{"ip": i, "count": c} for i, c in ip_counts.most_common(10)],
        detection_stats={"events_by_method": methods_ev, "detections_by_method": methods_det,
                         "ml_classes": {str(k): v for k, v in ml_classes.items()}, "alert_status": alert_status,
                         "false_positives": fp, "avg_risk": round(float(avg_risk), 1),
                         "mean_time_to_ack_s": round(sum(ack) / len(ack), 1) if ack else None,
                         "mean_time_to_resolve_s": round(sum(res) / len(res), 1) if res else None,
                         "incidents": len(incs)})


# ===================================================================== log upload
@bp.post("/ingest/upload")
@login_required
def upload():
    f = request.files.get("file")
    log_type = request.form.get("log_type", "auto")
    if f is None or not f.filename:
        return jsonify(error="No file provided"), 400
    name = secure_filename(f.filename)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ALLOWED_EXT:
        return jsonify(error=f"Unsupported file type .{ext}; use CSV, JSON, JSONL or TXT"), 400
    if log_type not in ("auto", "app", "network"):
        return jsonify(error="log_type must be auto, app or network"), 400
    content = f.read(C.MAX_UPLOAD_MB * 1024 * 1024 + 1)
    if len(content) > C.MAX_UPLOAD_MB * 1024 * 1024:
        return jsonify(error=f"File exceeds {C.MAX_UPLOAD_MB} MB"), 413
    with session_scope() as s:
        job = UploadJob(filename=name, file_type=ext, log_type=log_type, uploaded_by=g.user["username"])
        s.add(job)
        s.flush()
        job_id = job.id
    (UPLOAD_DIR / f"{job_id}_{name}").write_bytes(content)
    threading.Thread(target=_process_upload, args=(job_id, content, name, log_type), daemon=True).start()
    return jsonify(job_id=job_id, origin=f"upload:{job_id}"), 202


def _process_upload(job_id: int, content: bytes, name: str, log_type: str):
    origin = f"upload:{job_id}"
    p = get_pipeline()
    try:
        app_raw, net_raw, skipped = upload_parser.parse(content, name, log_type)
        app, net, bad = upload_parser.normalise_all(app_raw, net_raw, origin)
        app.sort(key=lambda r: r["ts"])
        net.sort(key=lambda r: r["ts"])
        for i in range(0, len(net), 500):
            p.ingest_net(net[i:i + 500], origin, "upload", normalised=True)
        for i in range(0, len(app), 500):
            p.ingest_app(app[i:i + 500], origin, normalised=True)
        last = {}
        for r in app:
            last[r["source_ip"]] = max(last.get(r["source_ip"], 0), r["ts"])
        for r in net:
            last[r["src_ip"]] = max(last.get(r["src_ip"], 0), r["ts"])
        # Let the detectors finish before the ML sweep over the uploaded sources.
        deadline = time.time() + 60
        while time.time() < deadline and (p.network_agent.inbox.qsize() or p.application_agent.inbox.qsize()
                                          or p.correlation_agent.inbox.qsize()):
            time.sleep(0.2)
        p.request_origin_sweep(origin, last)
        with session_scope() as s:
            job = s.get(UploadJob, job_id)
            job.status, job.finished_at = "completed", time.time()
            job.records_total, job.app_records, job.network_records = len(app) + len(net), len(app), len(net)
            job.skipped = skipped + bad
            job.message = (f"Parsed {len(app)} application and {len(net)} network records; "
                           f"{skipped + bad} line(s) skipped as unparseable/invalid.")
    except Exception as exc:
        with session_scope() as s:
            job = s.get(UploadJob, job_id)
            job.status, job.finished_at, job.message = "failed", time.time(), f"{type(exc).__name__}: {exc}"[:500]


@bp.get("/ingest/jobs")
@login_required
def upload_jobs():
    with session_scope(write=False) as s:
        jobs = s.query(UploadJob).order_by(UploadJob.created_at.desc()).limit(50).all()
        out = []
        for j in jobs:
            origin = f"upload:{j.id}"
            inc = s.query(func.count(Incident.id)).filter(Incident.origin == origin).scalar()
            ev = s.query(func.count(SecurityEvent.id)).filter(SecurityEvent.origin == origin).scalar()
            out.append(j.to_dict() | {"incidents": inc, "security_events": ev})
        return jsonify(items=out)


# ===================================================================== settings / n8n
@bp.get("/settings")
@login_required
def settings():
    keys = ["NET_CAPTURE_MODE", "NET_WINDOW", "NET_BURST_WINDOW", "NET_PORTSCAN_PORTS", "NET_BURST_CONNECTIONS",
            "NET_FAILED_CONNECTIONS", "NET_HALF_OPEN", "APP_WINDOW", "APP_FAILED_LOGINS", "APP_DISTINCT_USERS",
            "APP_UNAUTHORIZED", "APP_RATE_WINDOW", "APP_RATE_REQUESTS", "APP_NOT_FOUND", "CORRELATION_WINDOW",
            "CAMPAIGN_MIN_IPS", "ML_FEATURE_WINDOW", "ML_SWEEP_INTERVAL", "ML_SWEEP_PROBA", "ML_SWEEP_ANOMALY",
            "ALERT_MIN_SEVERITY", "N8N_ENABLED", "N8N_MIN_SEVERITY", "N8N_WEBHOOK_URL", "N8N_TIMEOUT", "TARGET_URL"]
    with session_scope(write=False) as s:
        notes = [n.to_dict() for n in s.query(Notification).order_by(Notification.created_at.desc()).limit(50)]
        counts = dict(s.query(Notification.status, func.count()).group_by(Notification.status).all())
    return jsonify(config={k: getattr(C, k) for k in keys}, notifications=notes, notification_counts=counts,
                   notifier=get_pipeline().notifier.last_result)


@bp.post("/settings/n8n/test")
@admin_required
def n8n_test():
    return jsonify(n8n.test_connection())


@bp.post("/notifications/<int:nid>/retry")
@admin_required
def retry_notification(nid: int):
    with session_scope() as s:
        n = s.get(Notification, nid)
        if n is None:
            return jsonify(error="Not found"), 404
        n.status, n.attempts, n.next_attempt_at = "pending", 0, time.time()
    return jsonify(ok=True)


# ===================================================================== simulation registry (lab traffic labels)
def _internal_ok() -> bool:
    return hmac.compare_digest(request.headers.get("X-Internal-Key", ""), C.INTERNAL_API_KEY)


@bp.post("/sim/sessions")
def sim_register():
    if not _internal_ok():
        return jsonify(error="Forbidden"), 403
    d = request.get_json(silent=True) or {}
    with session_scope() as s:
        row = SimSession(scenario=str(d.get("scenario", "unknown"))[:48], source_ip=str(d.get("source_ip", ""))[:45],
                         label=str(d.get("label", "unknown"))[:24], started_at=float(d.get("started_at") or time.time()))
        s.add(row)
        s.flush()
        out = row.to_dict()
    get_pipeline().sims.refresh(force=True)
    return jsonify(out), 201


@bp.post("/sim/sessions/<int:sid>/end")
def sim_end(sid: int):
    if not _internal_ok():
        return jsonify(error="Forbidden"), 403
    with session_scope() as s:
        row = s.get(SimSession, sid)
        if row is None:
            return jsonify(error="Not found"), 404
        row.ended_at = time.time()
        out = row.to_dict()
    get_pipeline().sims.refresh(force=True)
    return jsonify(out)


@bp.get("/sim/sessions")
@login_required
def sim_list():
    with session_scope(write=False) as s:
        return jsonify(items=[r.to_dict() for r in s.query(SimSession).order_by(SimSession.started_at.desc()).limit(200)])
