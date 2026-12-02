"""SOC platform relational schema (SQLAlchemy 2.0; SQLite by default, PostgreSQL via SOC_DATABASE_URL).

Relationships
    incidents 1─* security_events          (correlated evidence)
    incidents 1─* threat_detections        (ML/risk evaluations over time)
    incidents 1─1 alerts                   (dedup: one alert per incident)
    alerts    1─* notifications            (n8n outbox)
    alerts    1─* response_actions         (approval-gated responses)
    security_events.related_log_ids → app_logs.id / network_logs.id (raw evidence)
"""
from __future__ import annotations

import time

from sqlalchemy import (JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def now() -> float:
    return time.time()


class Base(DeclarativeBase):
    pass


class SocUser(Base):
    __tablename__ = "soc_users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="analyst")  # admin | analyst
    created_at: Mapped[float] = mapped_column(Float, default=now)
    last_login: Mapped[float | None] = mapped_column(Float, nullable=True)

    def to_dict(self):
        return {"id": self.id, "username": self.username, "role": self.role, "last_login": self.last_login}


class AppLog(Base):
    __tablename__ = "app_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(40), unique=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    level: Mapped[str] = mapped_column(String(12), default="info")
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    method: Mapped[str | None] = mapped_column(String(8), nullable=True)
    endpoint: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    session: Mapped[str | None] = mapped_column(String(16), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(160), nullable=True)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    origin: Mapped[str] = mapped_column(String(24), default="live", index=True)  # live | upload:<id>
    ingested_at: Mapped[float] = mapped_column(Float, default=now)

    __table_args__ = (Index("ix_app_ip_ts", "source_ip", "ts"),)

    def to_dict(self):
        return {"id": self.id, "event_id": self.event_id, "ts": self.ts, "event_type": self.event_type,
                "level": self.level, "user_id": self.user_id, "username": self.username,
                "source_ip": self.source_ip, "source_port": self.source_port, "method": self.method,
                "endpoint": self.endpoint, "status_code": self.status_code, "description": self.description,
                "metadata": self.meta or {}, "origin": self.origin, "user_agent": self.user_agent}


class NetworkLog(Base):
    __tablename__ = "network_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    end_ts: Mapped[float | None] = mapped_column(Float, nullable=True)
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    protocol: Mapped[str] = mapped_column(String(8), default="TCP")
    status: Mapped[str] = mapped_column(String(16), default="completed")  # established|completed|rejected|reset|half_open|request
    packets: Mapped[int] = mapped_column(Integer, default=0)
    bytes: Mapped[int] = mapped_column(Integer, default=0)
    duration: Mapped[float] = mapped_column(Float, default=0.0)
    tcp_flags: Mapped[str | None] = mapped_column(String(32), nullable=True)
    syn_count: Mapped[int] = mapped_column(Integer, default=0)
    capture_source: Mapped[str] = mapped_column(String(12), default="scapy", index=True)  # scapy|telemetry|simulated|upload
    origin: Mapped[str] = mapped_column(String(24), default="live", index=True)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    ingested_at: Mapped[float] = mapped_column(Float, default=now)

    __table_args__ = (Index("ix_net_ip_ts", "src_ip", "ts"),)

    def to_dict(self):
        return {"id": self.id, "ts": self.ts, "end_ts": self.end_ts, "src_ip": self.src_ip, "dst_ip": self.dst_ip,
                "src_port": self.src_port, "dst_port": self.dst_port, "protocol": self.protocol,
                "status": self.status, "packets": self.packets, "bytes": self.bytes,
                "duration": round(self.duration or 0, 4), "tcp_flags": self.tcp_flags,
                "capture_source": self.capture_source, "origin": self.origin, "metadata": self.meta or {}}


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_key: Mapped[str] = mapped_column(String(24), unique=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    origin: Mapped[str] = mapped_column(String(24), default="live")
    category: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(160))
    severity: Mapped[str] = mapped_column(String(10), default="low")
    status: Mapped[str] = mapped_column(String(12), default="open", index=True)  # open | closed | resolved
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float, index=True)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    network_event_count: Mapped[int] = mapped_column(Integer, default=0)
    app_event_count: Mapped[int] = mapped_column(Integer, default=0)
    event_types: Mapped[list] = mapped_column(JSON, default=list)
    explanation: Mapped[str] = mapped_column(Text, default="")
    correlation_rule: Mapped[str | None] = mapped_column(String(64), nullable=True)
    campaign_id: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)
    targets: Mapped[dict] = mapped_column(JSON, default=dict)  # usernames, endpoints, ports
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    updated_at: Mapped[float] = mapped_column(Float, default=now)

    events: Mapped[list["SecurityEvent"]] = relationship(back_populates="incident", order_by="SecurityEvent.ts")
    detections: Mapped[list["ThreatDetection"]] = relationship(back_populates="incident", order_by="ThreatDetection.ts")
    alert: Mapped["Alert | None"] = relationship(back_populates="incident", uselist=False)

    def to_dict(self):
        return {"id": self.id, "incident_key": self.incident_key, "source_ip": self.source_ip, "origin": self.origin,
                "category": self.category, "title": self.title, "severity": self.severity, "status": self.status,
                "first_seen": self.first_seen, "last_seen": self.last_seen, "event_count": self.event_count,
                "network_event_count": self.network_event_count, "app_event_count": self.app_event_count,
                "event_types": self.event_types or [], "explanation": self.explanation,
                "correlation_rule": self.correlation_rule, "campaign_id": self.campaign_id,
                "targets": self.targets or {}, "risk_score": round(self.risk_score or 0, 1)}


class SecurityEvent(Base):
    """Standardised security event produced by an agent (see core/events.py)."""
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(32), unique=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    source_type: Mapped[str] = mapped_column(String(12), index=True)  # network | application | ml
    agent: Mapped[str] = mapped_column(String(32))
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    category: Mapped[str] = mapped_column(String(48), index=True)
    description: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    detection_method: Mapped[str] = mapped_column(String(8), default="rule")  # rule | ml
    threat_score: Mapped[float] = mapped_column(Float, default=0.0)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    related_log_ids: Mapped[list] = mapped_column(JSON, default=list)
    related_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    origin: Mapped[str] = mapped_column(String(24), default="live")
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)

    incident: Mapped[Incident | None] = relationship(back_populates="events")

    def to_dict(self):
        return {"id": self.id, "event_id": self.event_id, "ts": self.ts, "source_type": self.source_type,
                "agent": self.agent, "source_ip": self.source_ip, "user_id": self.user_id,
                "category": self.category, "description": self.description, "severity": self.severity,
                "detection_method": self.detection_method, "threat_score": round(self.threat_score or 0, 3),
                "evidence": self.evidence or {}, "related_log_ids": self.related_log_ids or [],
                "related_event_ids": self.related_event_ids or [], "origin": self.origin,
                "incident_id": self.incident_id}


class ThreatDetection(Base):
    __tablename__ = "threat_detections"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    ts: Mapped[float] = mapped_column(Float, default=now, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    threat_category: Mapped[str] = mapped_column(String(64))
    rule_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ml_class: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ml_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    class_probabilities: Mapped[dict] = mapped_column(JSON, default=dict)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_raw: Mapped[float] = mapped_column(Float, default=0.0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(10))
    detection_method: Mapped[str] = mapped_column(String(12))  # rule | ml | rule+ml
    features: Mapped[dict] = mapped_column(JSON, default=dict)
    explanation: Mapped[dict] = mapped_column(JSON, default=dict)
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)

    incident: Mapped[Incident | None] = relationship(back_populates="detections")

    def to_dict(self):
        return {"id": self.id, "incident_id": self.incident_id, "ts": self.ts, "source_ip": self.source_ip,
                "threat_category": self.threat_category, "rule_category": self.rule_category,
                "ml_class": self.ml_class, "ml_confidence": round(self.ml_confidence or 0, 4),
                "class_probabilities": self.class_probabilities or {}, "anomaly_score": round(self.anomaly_score or 0, 4),
                "anomaly_raw": round(self.anomaly_raw or 0, 4), "risk_score": round(self.risk_score or 0, 1),
                "severity": self.severity, "detection_method": self.detection_method,
                "features": self.features or {}, "explanation": self.explanation or {},
                "model_version": self.model_version}


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_key: Mapped[str] = mapped_column(String(24), unique=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), unique=True)
    detection_id: Mapped[int | None] = mapped_column(ForeignKey("threat_detections.id"), nullable=True)
    ts: Mapped[float] = mapped_column(Float, default=now, index=True)
    updated_at: Mapped[float] = mapped_column(Float, default=now)
    threat_type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text)
    source_ip: Mapped[str] = mapped_column(String(45))
    status: Mapped[str] = mapped_column(String(14), default="new", index=True)  # new | acknowledged | resolved
    acknowledged_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    acknowledged_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resolved_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    false_positive: Mapped[bool] = mapped_column(Boolean, default=False)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    recommended_actions: Mapped[list] = mapped_column(JSON, default=list)

    incident: Mapped[Incident] = relationship(back_populates="alert")
    notifications: Mapped[list["Notification"]] = relationship(back_populates="alert")

    def to_dict(self):
        return {"id": self.id, "alert_key": self.alert_key, "incident_id": self.incident_id,
                "incident_key": self.incident.incident_key if self.incident else None,
                "detection_id": self.detection_id, "ts": self.ts, "updated_at": self.updated_at,
                "threat_type": self.threat_type, "severity": self.severity, "title": self.title,
                "description": self.description, "source_ip": self.source_ip, "status": self.status,
                "acknowledged_by": self.acknowledged_by, "acknowledged_at": self.acknowledged_at,
                "resolved_by": self.resolved_by, "resolved_at": self.resolved_at,
                "resolution_note": self.resolution_note, "false_positive": self.false_positive,
                "occurrences": self.occurrences, "risk_score": round(self.risk_score or 0, 1),
                "recommended_actions": self.recommended_actions or []}


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), index=True)
    channel: Mapped[str] = mapped_column(String(16), default="n8n")
    status: Mapped[str] = mapped_column(String(12), default="pending", index=True)  # pending|sent|failed|disabled
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    next_attempt_at: Mapped[float] = mapped_column(Float, default=now)
    sent_at: Mapped[float | None] = mapped_column(Float, nullable=True)

    alert: Mapped[Alert] = relationship(back_populates="notifications")

    def to_dict(self):
        return {"id": self.id, "alert_id": self.alert_id, "channel": self.channel, "status": self.status,
                "attempts": self.attempts, "last_error": self.last_error, "created_at": self.created_at,
                "sent_at": self.sent_at, "next_attempt_at": self.next_attempt_at}


class ResponseAction(Base):
    __tablename__ = "response_actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id"), nullable=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    action_type: Mapped[str] = mapped_column(String(24))  # block_ip | unblock_ip
    target: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(12), default="approved")  # approved | executed | failed
    approved_by: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    result: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    executed_at: Mapped[float | None] = mapped_column(Float, nullable=True)

    def to_dict(self):
        return {"id": self.id, "alert_id": self.alert_id, "incident_id": self.incident_id,
                "action_type": self.action_type, "target": self.target, "status": self.status,
                "approved_by": self.approved_by, "reason": self.reason, "result": self.result,
                "created_at": self.created_at, "executed_at": self.executed_at}


class AgentStatus(Base):
    __tablename__ = "agent_status"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(48))
    state: Mapped[str] = mapped_column(String(12), default="starting")  # active|processing|idle|paused|error|stopped
    processed: Mapped[int] = mapped_column(Integer, default=0)
    emitted: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    last_heartbeat: Mapped[float] = mapped_column(Float, default=now)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0)
    avg_ms: Mapped[float] = mapped_column(Float, default=0.0)
    started_at: Mapped[float] = mapped_column(Float, default=now)


class AgentHistory(Base):
    __tablename__ = "agent_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent: Mapped[str] = mapped_column(String(32), index=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    processed: Mapped[int] = mapped_column(Integer, default=0)
    emitted: Mapped[int] = mapped_column(Integer, default=0)
    errors: Mapped[int] = mapped_column(Integer, default=0)
    avg_ms: Mapped[float] = mapped_column(Float, default=0.0)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0)

    def to_dict(self):
        return {"agent": self.agent, "ts": self.ts, "processed": self.processed, "emitted": self.emitted,
                "errors": self.errors, "avg_ms": round(self.avg_ms, 3), "queue_depth": self.queue_depth}


class MLModel(Base):
    __tablename__ = "ml_models"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(48))
    algorithm: Mapped[str] = mapped_column(String(48))
    version: Mapped[str] = mapped_column(String(32))
    trained_at: Mapped[float] = mapped_column(Float)
    path: Mapped[str] = mapped_column(String(255))
    dataset: Mapped[str] = mapped_column(String(255))
    data_note: Mapped[str] = mapped_column(Text)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    features: Mapped[list] = mapped_column(JSON, default=list)
    active: Mapped[bool] = mapped_column(Boolean, default=True)

    def to_dict(self):
        return {"id": self.id, "name": self.name, "algorithm": self.algorithm, "version": self.version,
                "trained_at": self.trained_at, "path": self.path, "dataset": self.dataset,
                "data_note": self.data_note, "metrics": self.metrics or {}, "features": self.features or [],
                "active": self.active}


class UploadJob(Base):
    __tablename__ = "upload_jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    file_type: Mapped[str] = mapped_column(String(8))
    log_type: Mapped[str] = mapped_column(String(12))
    status: Mapped[str] = mapped_column(String(12), default="processing")
    records_total: Mapped[int] = mapped_column(Integer, default=0)
    app_records: Mapped[int] = mapped_column(Integer, default=0)
    network_records: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    uploaded_by: Mapped[str] = mapped_column(String(32))
    message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=now)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)

    def to_dict(self):
        return {"id": self.id, "filename": self.filename, "file_type": self.file_type, "log_type": self.log_type,
                "status": self.status, "records_total": self.records_total, "app_records": self.app_records,
                "network_records": self.network_records, "skipped": self.skipped, "uploaded_by": self.uploaded_by,
                "message": self.message, "created_at": self.created_at, "finished_at": self.finished_at,
                "origin": f"upload:{self.id}"}


class SimSession(Base):
    """Registered traffic-simulation run. Logs from `source_ip` during
    [started_at, ended_at] are labelled traffic_class='simulated' (lab traffic),
    everything else is 'live'."""
    __tablename__ = "sim_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scenario: Mapped[str] = mapped_column(String(48))
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    label: Mapped[str] = mapped_column(String(24))  # ground-truth class used for ML datasets
    started_at: Mapped[float] = mapped_column(Float)
    ended_at: Mapped[float | None] = mapped_column(Float, nullable=True)

    def to_dict(self):
        return {"id": self.id, "scenario": self.scenario, "source_ip": self.source_ip, "label": self.label,
                "started_at": self.started_at, "ended_at": self.ended_at}
