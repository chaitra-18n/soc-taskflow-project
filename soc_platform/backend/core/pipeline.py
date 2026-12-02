"""Pipeline orchestrator.

    Target App activity
        → collectors (JSONL tail of app logs · Scapy live capture | telemetry fallback · uploads)
        → preprocessing (normalise, validate, label live vs simulated traffic, persist raw logs)
        → Network Agent / Application Agent → SecurityEvents
        → Correlation Agent → incidents
        → Threat Detection Agent (RF + IF) → detections
        → Alert & Response Agent → alerts, n8n
        → Socket.IO → dashboard
"""
from __future__ import annotations

import logging
import threading
import time

from ..agents.alert_agent import AlertResponseAgent
from ..agents.application_agent import ApplicationAgent
from ..agents.correlation_agent import CorrelationAgent
from ..agents.network_agent import NetworkAgent
from ..agents.threat_agent import ThreatDetectionAgent
from ..collectors.log_tailer import JsonlTailer
from ..collectors.network_sniffer import FlowSniffer
from ..collectors.suricata_eve import SuricataCollector
from ..config import SocConfig as C
from ..database.db import session_scope
from ..database.models import AppLog, NetworkLog, SimSession
from ..integrations.n8n import N8nNotifier
from ..preprocessing.normalizer import normalize_app, normalize_net
from .bus import broadcaster

log = logging.getLogger("soc.pipeline")


class SimRegistry:
    """Caches registered simulation sessions to label traffic as simulated vs live."""

    def __init__(self):
        self.sessions: list[tuple[str, float, float, str, str]] = []
        self.loaded = 0.0
        self.lock = threading.Lock()

    def refresh(self, force=False):
        if not force and time.time() - self.loaded < 2:
            return
        with session_scope(write=False) as s:
            rows = s.query(SimSession).filter(SimSession.started_at >= time.time() - 86400 * 7).all()
            sessions = [(r.source_ip, r.started_at, r.ended_at or float("inf"), r.scenario, r.label) for r in rows]
        with self.lock:
            self.sessions, self.loaded = sessions, time.time()

    def lookup(self, ip: str, ts: float):
        self.refresh()
        for sip, start, end, scenario, label in self.sessions:
            if sip == ip and start - 1 <= ts <= end + 5:
                return scenario, label
        return None


class Pipeline:
    def __init__(self):
        self.network_agent = NetworkAgent()
        self.application_agent = ApplicationAgent()
        self.correlation_agent = CorrelationAgent()
        self.threat_agent = ThreatDetectionAgent()
        self.alert_agent = AlertResponseAgent()
        # Wiring: detectors → correlation → threat → alert ; threat (ML sweep) → correlation
        self.network_agent.connect(self.correlation_agent)
        self.application_agent.connect(self.correlation_agent)
        self.correlation_agent.threat_agent = self.threat_agent
        self.threat_agent.alert_agent = self.alert_agent
        self.threat_agent.correlation_agent = self.correlation_agent
        self.agents = [self.network_agent, self.application_agent, self.correlation_agent, self.threat_agent,
                       self.alert_agent]
        self.sims = SimRegistry()
        self.notifier = N8nNotifier()
        self.app_tailer: JsonlTailer | None = None
        self.telemetry_tailer: JsonlTailer | None = None
        self.sniffer: FlowSniffer | None = None
        self.suricata: SuricataCollector | None = None
        self.capture_mode = "off"
        self.capture_note = ""
        self.counters = {"app_ingested": 0, "net_ingested": 0}
        self.started = False

    # ------------------------------------------------------------ lifecycle
    def start(self, collectors: bool = True):
        if self.started:
            return
        self.started = True
        for a in self.agents:
            a.start()
        self.notifier.start()
        if collectors:
            self.start_collectors()

    def start_collectors(self):
        self.app_tailer = JsonlTailer("app_log_collector", C.APP_LOG_FILE,
                                      lambda recs: self.ingest_app(recs, "live"), from_start=C.TAIL_FROM_START)
        self.app_tailer.start()
        mode = (C.NET_CAPTURE_MODE or "auto").lower()
        if mode == "suricata":
            self.suricata = SuricataCollector(self, C.SURICATA_EVE_FILE, C.NET_TARGET_HOST, C.NET_EXCLUDE_PORTS,
                                              from_start=C.TAIL_FROM_START)
            self.suricata.start()
            self.capture_mode = "suricata"
            self.capture_note = f"Suricata eve.json: {C.SURICATA_EVE_FILE}"
        if mode in ("auto", "scapy"):
            self.sniffer = FlowSniffer(lambda recs: self.ingest_net(recs, "live", "scapy"), C.NET_TARGET_HOST,
                                       C.NET_EXCLUDE_PORTS, C.NET_IFACE)
            if self.sniffer.start():
                self.capture_mode = "scapy"
                self.capture_note = "Live packet capture (Scapy)"
            else:
                self.capture_note = f"Scapy unavailable: {self.sniffer.error}"
                if mode == "scapy":
                    self.capture_mode = "error"
        if self.capture_mode not in ("scapy", "error") and mode in ("auto", "telemetry"):
            self.telemetry_tailer = JsonlTailer("net_telemetry_collector", C.NET_TELEMETRY_FILE,
                                                lambda recs: self.ingest_net(recs, "live", "telemetry"),
                                                from_start=C.TAIL_FROM_START)
            self.telemetry_tailer.start()
            self.capture_mode = "telemetry"
            self.capture_note = ("DEGRADED: server-socket telemetry only (no packet visibility: port scans and "
                                 "half-open connections are not observable). " + self.capture_note).strip()
        log.info("network collection mode: %s — %s", self.capture_mode, self.capture_note)

    def stop(self):
        for a in self.agents:
            a.stop()
        self.notifier.stop()
        for t in (self.app_tailer, self.telemetry_tailer):
            if t:
                t.stop()
        if self.sniffer:
            self.sniffer.stop()
        if self.suricata:
            self.suricata.stop()

    # ------------------------------------------------------------ ingestion
    def _label(self, ip: str, ts: float, meta: dict):
        hit = self.sims.lookup(ip, ts)
        meta["traffic_class"] = "simulated" if hit else "live"
        if hit:
            meta["scenario"] = hit[0]

    def ingest_app(self, raw: list[dict], origin: str = "live", normalised: bool = False) -> int:
        recs = raw if normalised else [r for r in (normalize_app(x, origin) for x in raw) if r]
        if not recs:
            return 0
        if origin == "live":
            for r in recs:
                r["meta"] = dict(r.get("meta") or {})
                self._label(r["source_ip"], r["ts"], r["meta"])
        with session_scope() as s:
            ids = [r["event_id"] for r in recs]
            existing = {e for (e,) in s.query(AppLog.event_id).filter(AppLog.event_id.in_(ids))}
            fresh = [r for r in recs if r["event_id"] not in existing]
            rows = [AppLog(**r) for r in fresh]
            s.add_all(rows)
            s.flush()
            for r, row in zip(fresh, rows):
                r["id"] = row.id
        if not fresh:
            return 0
        self.counters["app_ingested"] += len(fresh)
        self.application_agent.submit({"records": fresh})
        broadcaster.emit("app_logs", [_slim_app(r) for r in fresh[-25:]])
        return len(fresh)

    def ingest_net(self, raw: list[dict], origin: str = "live", capture_source: str | None = None,
                   normalised: bool = False) -> int:
        recs = raw if normalised else [r for r in (normalize_net(x, origin, capture_source) for x in raw) if r]
        if not recs:
            return 0
        if origin == "live":
            for r in recs:
                self._label(r["src_ip"], r["ts"], r["meta"])
        with session_scope() as s:
            rows = [NetworkLog(**r) for r in recs]
            s.add_all(rows)
            s.flush()
            for r, row in zip(recs, rows):
                r["id"] = row.id
        self.counters["net_ingested"] += len(recs)
        self.network_agent.submit({"records": sorted(recs, key=lambda r: r["ts"])})
        broadcaster.emit("network_logs", [_slim_net(r) for r in recs[-25:]])
        return len(recs)

    def request_origin_sweep(self, origin: str, sources: dict[str, float]):
        self.threat_agent.submit({"type": "sweep_origin", "origin": origin, "sources": sources})

    def collectors_info(self) -> dict:
        if self.suricata:
            return {"capture_mode": self.capture_mode, "capture_note": self.capture_note,
                    "app_collector": self.app_tailer.info() if self.app_tailer else None,
                    "network_collector": self.suricata.info(), "counters": dict(self.counters)}
        net = self.sniffer.info() if self.sniffer and self.capture_mode == "scapy" else (
            {"mode": "telemetry", **self.telemetry_tailer.info()} if self.telemetry_tailer else {"mode": self.capture_mode})
        if self.sniffer and self.capture_mode != "scapy":
            net["scapy_error"] = self.sniffer.error
        return {"capture_mode": self.capture_mode, "capture_note": self.capture_note,
                "app_collector": self.app_tailer.info() if self.app_tailer else None, "network_collector": net,
                "counters": dict(self.counters)}


def _slim_app(r):
    return {k: r.get(k) for k in ("id", "ts", "event_type", "level", "source_ip", "username", "endpoint",
                                  "status_code", "description", "origin")} | {
        "traffic_class": (r.get("meta") or {}).get("traffic_class")}


def _slim_net(r):
    return {k: r.get(k) for k in ("id", "ts", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "status",
                                  "bytes", "packets", "duration", "capture_source", "origin")} | {
        "traffic_class": (r.get("meta") or {}).get("traffic_class")}


pipeline: Pipeline | None = None


def get_pipeline() -> Pipeline:
    global pipeline
    if pipeline is None:
        pipeline = Pipeline()
    return pipeline
