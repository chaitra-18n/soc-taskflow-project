"""AGENT 1 — Network Agent.

Consumes normalised network flow records (live Scapy capture, telemetry
fallback, or uploads) and detects, per source IP over event-time windows:

    port_scan                      distinct destination ports
    connection_burst               connections in a short burst window
    repeated_connection_attempts   rejected / reset connections
    syn_activity                   half-open (SYN without completed handshake)
    unexpected_port_access         connections to non-service ports
    unusual_traffic_volume         bytes transferred

Every detection is emitted as a standardised SecurityEvent (rule-based).
"""
from __future__ import annotations

from collections import Counter, defaultdict

from ..config import SocConfig as C
from ..core.bus import Agent, broadcaster
from ..core.events import SecurityEventData
from .common import LevelGate, Window, persist_event

FAILED = {"rejected", "reset"}


class NetworkAgent(Agent):
    name_key = "network_agent"
    display_name = "Network Agent"
    tick_interval = 30

    def __init__(self):
        super().__init__()
        self.windows: dict[tuple, Window] = defaultdict(lambda: Window(C.NET_WINDOW))
        self.gate = LevelGate()
        self.service_ports = {C.NET_TARGET_PORT}
        self._suri_seen: dict = {}

    def handle(self, message: dict) -> None:
        for rec in message.get("records", []):
            self.analyse(rec)
        for alert in message.get("suricata_alerts", []):
            self.suricata_alert(alert)

    def suricata_alert(self, a: dict) -> None:
        """A Suricata IDS signature match becomes a standard SecurityEvent (one per source+signature per window)."""
        key = (a["src_ip"], a.get("signature_id"))
        last = self._suri_seen.get(key)
        if last is not None and a["ts"] - last < C.NET_WINDOW:
            return
        if len(self._suri_seen) > 5000:
            self._suri_seen.clear()
        self._suri_seen[key] = a["ts"]
        sev = {1: "high", 2: "medium"}.get(a.get("severity"), "low")
        score = {"high": 0.8, "medium": 0.55, "low": 0.3}[sev]
        ev = SecurityEventData(
            source_type="network", agent=self.name_key, source_ip=a["src_ip"], category="suricata_alert",
            description=f"Suricata signature: {a['signature']}", severity=sev, ts=a["ts"], detection_method="rule",
            threat_score=score, evidence={
                "engine": "suricata", "signature": a["signature"], "signature_id": a.get("signature_id"),
                "signature_category": a.get("signature_category"), "dest_ip": a.get("dest_ip"),
                "dest_port": a.get("dest_port"), "proto": a.get("proto"), "action": a.get("action"),
                "suricata_severity": a.get("severity"), "window_seconds": C.NET_WINDOW, "threshold": 1,
                "capture_source": "suricata"}, origin="live")
        persist_event(ev)
        self.send({"type": "security_event", "event": ev})
        broadcaster.emit("security_event", ev.to_dict())

    def analyse(self, r: dict) -> list[SecurityEventData]:
        key = (r["origin"], r["src_ip"])
        win = self.windows[key]
        win.add(r["ts"], r)
        ts = r["ts"]
        flows = win.all()
        burst = win.since(ts - C.NET_BURST_WINDOW)
        out: list[SecurityEventData] = []

        def emit(rule, levels, value, severities, desc, evidence, related):
            lvl = self.gate.check(key + (rule,), value, levels, ts, rearm=C.NET_WINDOW)
            if lvl is None:
                return
            ev = SecurityEventData(
                source_type="network", agent=self.name_key, source_ip=r["src_ip"], category=rule,
                description=desc, severity=severities[lvl], ts=ts, detection_method="rule",
                threat_score=min(1.0, value / (levels[-1] * 1.5)), evidence=evidence | {
                    "window_seconds": evidence.get("window_seconds", C.NET_WINDOW), "threshold": levels[0],
                    "capture_source": r.get("capture_source")},
                related_log_ids=[f.get("id") for f in related if f.get("id")][-50:], origin=r["origin"])
            persist_event(ev)
            out.append(ev)
            self.send({"type": "security_event", "event": ev})
            broadcaster.emit("security_event", ev.to_dict())

        # 1) port scan — distinct destination ports in the window
        ports = {f["dst_port"] for f in flows if f.get("dst_port") is not None}
        if len(ports) >= C.NET_PORTSCAN_PORTS:
            failed = sum(1 for f in flows if f["status"] in FAILED or f["status"] == "half_open")
            sample = sorted(ports)[:25]
            emit("port_scan", [C.NET_PORTSCAN_PORTS, C.NET_PORTSCAN_PORTS * 3, C.NET_PORTSCAN_PORTS * 10],
                 len(ports), ["medium", "high", "high"],
                 f"Port scan: {len(ports)} distinct destination ports probed in {C.NET_WINDOW}s "
                 f"({failed} refused/half-open)",
                 {"distinct_ports": len(ports), "ports_sample": sample, "refused_or_half_open": failed,
                  "connections": len(flows)}, flows)

        # 2) connection burst
        if len(burst) >= C.NET_BURST_CONNECTIONS:
            emit("connection_burst", [C.NET_BURST_CONNECTIONS, C.NET_BURST_CONNECTIONS * 3, C.NET_BURST_CONNECTIONS * 8],
                 len(burst), ["medium", "high", "high"],
                 f"Unusual connection burst: {len(burst)} connections in {C.NET_BURST_WINDOW}s",
                 {"connections_in_burst": len(burst), "window_seconds": C.NET_BURST_WINDOW,
                  "dst_ports": dict(Counter(f.get("dst_port") for f in burst).most_common(5))}, burst)

        # 3) repeated failed connection attempts
        failed_flows = [f for f in flows if f["status"] in FAILED]
        if len(failed_flows) >= C.NET_FAILED_CONNECTIONS:
            emit("repeated_connection_attempts", [C.NET_FAILED_CONNECTIONS, C.NET_FAILED_CONNECTIONS * 4],
                 len(failed_flows), ["medium", "high"],
                 f"Repeated failed connection attempts: {len(failed_flows)} refused/reset in {C.NET_WINDOW}s",
                 {"failed_connections": len(failed_flows),
                  "statuses": dict(Counter(f["status"] for f in failed_flows))}, failed_flows)

        # 4) SYN-related half-open activity
        half_open = [f for f in flows if f["status"] == "half_open"]
        if len(half_open) >= C.NET_HALF_OPEN:
            emit("syn_activity", [C.NET_HALF_OPEN, C.NET_HALF_OPEN * 5], len(half_open), ["medium", "high"],
                 f"SYN activity: {len(half_open)} half-open connections (SYN without completed handshake)",
                 {"half_open": len(half_open), "syn_packets": sum(f.get("syn_count", 0) for f in half_open)}, half_open)

        # 5) access to non-service ports (below the port-scan threshold)
        odd_ports = {f["dst_port"] for f in flows if f.get("dst_port") and f["dst_port"] not in self.service_ports}
        if 3 <= len(odd_ports) < C.NET_PORTSCAN_PORTS:
            emit("unexpected_port_access", [3], len(odd_ports), ["low"],
                 f"Connections to {len(odd_ports)} non-service ports",
                 {"ports": sorted(odd_ports)[:15]}, [f for f in flows if f.get("dst_port") in odd_ports])

        # 6) traffic volume
        volume = sum(f.get("bytes", 0) for f in flows)
        if volume >= C.NET_VOLUME_BYTES:
            emit("unusual_traffic_volume", [C.NET_VOLUME_BYTES, C.NET_VOLUME_BYTES * 5], volume, ["low", "medium"],
                 f"Unusual traffic volume: {volume / 1e6:.1f} MB in {C.NET_WINDOW}s",
                 {"bytes": volume}, flows)
        return out

    def on_tick(self) -> None:
        newest = max((w.newest() for w in self.windows.values()), default=0)
        for k in [k for k, w in self.windows.items() if newest - w.newest() > C.NET_WINDOW * 3]:
            self.windows.pop(k, None)
        self.gate.prune(newest, C.NET_WINDOW * 5)
