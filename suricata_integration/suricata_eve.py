"""Suricata EVE JSON collector.

Suricata (an open-source network IDS) writes one JSON object per line to ``eve.json``.
This module tails that file and feeds the SOC pipeline:

    event_type "flow"   -> a normalised network flow record  -> Network Agent (same rules as the Scapy sniffer)
    event_type "alert"  -> a Suricata signature match        -> Network Agent -> a standard SecurityEvent

Enable it with   NET_CAPTURE_MODE=suricata   and   SURICATA_EVE_FILE=/path/to/eve.json   in .env

Notes
* ``src_ip`` in a Suricata flow is the connection *initiator* (the client / attacker), exactly like the
  Scapy sniffer's "client".
* Suricata writes a flow event when the flow ENDS (closed or timed out), so detections can arrive a few
  seconds to a minute after the traffic. Lower the ``flow-timeouts`` in suricata.yaml for faster demos.
* Only traffic *to* the monitored host (``TARGET_HOST``) is used, and the SOC's own ports are excluded,
  mirroring the Scapy sniffer, so the SOC does not alert on itself.
"""
from __future__ import annotations

import logging
from collections import deque
from datetime import datetime
from typing import Callable

log = logging.getLogger("soc.suricata")

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
_FLAG_NAMES = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"),
               (0x40, "ECE"), (0x80, "CWR")]

# Engine / decoder events (checksum errors, stream anomalies ...). They are noisy on loopback and are
# not attacks, so they are ignored by default.
ENGINE_ALERT_PREFIX = "SURICATA "


# ------------------------------------------------------------------ helpers
def parse_eve_ts(value) -> float | None:
    """Suricata timestamps look like 2023-09-18T06:13:33.324862+0000."""
    if value in (None, ""):
        return None
    s = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _hex(value) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(str(value), 16)
    except ValueError:
        return None


def _flag_names(n: int | None) -> str | None:
    if not n:
        return None
    return ",".join(name for bit, name in _FLAG_NAMES if n & bit) or None


def flow_status(ev: dict) -> str:
    """Map a Suricata flow event to the SOC's connection status:
    completed | established | rejected | reset | half_open."""
    if str(ev.get("proto", "")).upper() != "TCP":
        return "completed"
    tcp = ev.get("tcp") or {}
    flow = ev.get("flow") or {}
    ts_f, tc_f = _hex(tcp.get("tcp_flags_ts")), _hex(tcp.get("tcp_flags_tc"))
    if ts_f is not None or tc_f is not None:
        ts_f, tc_f = ts_f or 0, tc_f or 0
        handshake = bool(tc_f & SYN) and bool(tc_f & ACK)          # server answered the SYN with SYN/ACK
        if not handshake:
            return "rejected" if (tc_f & RST) else "half_open"     # RST answer = refused, no answer = half-open
        if (ts_f | tc_f) & RST:
            return "reset"
        return "completed" if (ts_f | tc_f) & FIN else "established"
    # fallback when directional flags are missing
    pkts_tc = int(flow.get("pkts_toclient") or 0)
    if tcp.get("rst"):
        return "rejected" if pkts_tc <= 1 else "reset"
    if tcp.get("syn") and pkts_tc == 0:
        return "half_open"
    if tcp.get("fin"):
        return "completed"
    state = str(tcp.get("state") or "").lower()
    if state == "established":
        return "established"
    if state == "syn_sent":
        return "half_open"
    return "completed"


def _skip_ports(ev: dict, exclude_ports: set) -> bool:
    return bool(exclude_ports) and (ev.get("src_port") in exclude_ports or ev.get("dest_port") in exclude_ports)


def flow_to_record(ev: dict, target_host: str | None = None, exclude_ports=()) -> dict | None:
    """Suricata ``flow`` event -> raw network record (input of normalize_net). None = not relevant."""
    if ev.get("event_type") != "flow":
        return None
    if target_host and ev.get("dest_ip") != target_host:
        return None
    if _skip_ports(ev, set(exclude_ports or ())):
        return None
    flow = ev.get("flow") or {}
    tcp = ev.get("tcp") or {}
    start = parse_eve_ts(flow.get("start")) or parse_eve_ts(ev.get("timestamp"))
    if start is None or not ev.get("src_ip"):
        return None
    end = parse_eve_ts(flow.get("end")) or start
    to_server_flags = _hex(tcp.get("tcp_flags_ts")) or 0
    return {
        "ts": start, "end_ts": max(end, start),
        "src_ip": ev.get("src_ip"), "src_port": ev.get("src_port"),
        "dst_ip": ev.get("dest_ip"), "dst_port": ev.get("dest_port"),
        "protocol": str(ev.get("proto") or "TCP").upper(),
        "status": flow_status(ev),
        "packets": int(flow.get("pkts_toserver") or 0) + int(flow.get("pkts_toclient") or 0),
        "bytes": int(flow.get("bytes_toserver") or 0) + int(flow.get("bytes_toclient") or 0),
        "duration": round(max(end - start, 0.0), 4),
        "tcp_flags": _flag_names(_hex(tcp.get("tcp_flags"))),
        "syn_count": 1 if (to_server_flags & SYN or tcp.get("syn")) else 0,
        "requests": 1 if int(flow.get("bytes_toserver") or 0) > 0 else 0,
        "capture_source": "suricata",
    }


def alert_to_event(ev: dict, target_host: str | None = None, exclude_ports=(),
                   ignore_engine_alerts: bool = True) -> dict | None:
    """Suricata ``alert`` event -> a compact dict for the Network Agent. None = not relevant."""
    if ev.get("event_type") != "alert":
        return None
    al = ev.get("alert") or {}
    sig = str(al.get("signature") or "")
    if not sig or (ignore_engine_alerts and sig.startswith(ENGINE_ALERT_PREFIX)):
        return None
    if _skip_ports(ev, set(exclude_ports or ())):
        return None
    src, dst = ev.get("src_ip"), ev.get("dest_ip")
    if target_host:
        if dst == target_host:
            attacker = src                      # request-side alert: the sender is the attacker
        elif src == target_host:
            attacker = dst                      # response-side alert: the receiver is the attacker
        else:
            return None
    else:
        attacker = src
    ts = parse_eve_ts(ev.get("timestamp"))
    if ts is None or not attacker:
        return None
    return {"ts": ts, "src_ip": attacker, "dest_ip": dst if attacker == src else src,
            "dest_port": ev.get("dest_port") if attacker == src else ev.get("src_port"),
            "proto": str(ev.get("proto") or "").upper(), "signature": sig[:200],
            "signature_id": al.get("signature_id"), "signature_category": al.get("category"),
            "severity": int(al.get("severity") or 3), "action": al.get("action"),
            "flow_id": ev.get("flow_id")}


# ------------------------------------------------------------------ collector
class SuricataCollector:
    """Tails eve.json and pushes flows / alerts into the pipeline."""

    def __init__(self, pipeline, path, target_host: str | None, exclude_ports, from_start: bool = False,
                 tailer_factory: Callable | None = None):
        self.pipeline = pipeline
        self.path = path
        self.target_host = target_host
        self.exclude_ports = set(exclude_ports or [])
        self.flows_seen = self.flows_ingested = self.alerts_seen = self.alerts_forwarded = 0
        self.recent_alerts: deque = deque(maxlen=20)
        if tailer_factory is None:                      # imported lazily so the converters work without the SOC config
            from .log_tailer import JsonlTailer as tailer_factory  # type: ignore
        self.tailer = tailer_factory("suricata_eve_collector", path, self._on_batch, from_start=from_start)

    def start(self):
        self.tailer.start()
        log.info("Suricata collector tailing %s", self.path)

    def stop(self):
        self.tailer.stop()

    def _on_batch(self, batch: list[dict]) -> None:
        flows, alerts = [], []
        for ev in batch:
            et = ev.get("event_type")
            if et == "flow":
                self.flows_seen += 1
                rec = flow_to_record(ev, self.target_host, self.exclude_ports)
                if rec:
                    flows.append(rec)
            elif et == "alert":
                self.alerts_seen += 1
                a = alert_to_event(ev, self.target_host, self.exclude_ports)
                if a:
                    alerts.append(a)
        if flows:
            self.flows_ingested += self.pipeline.ingest_net(flows, "live", "suricata") or 0
        if alerts:
            self.alerts_forwarded += len(alerts)
            self.recent_alerts.extend({"ts": a["ts"], "src_ip": a["src_ip"], "signature": a["signature"]} for a in alerts)
            self.pipeline.network_agent.submit({"records": [], "suricata_alerts": alerts})

    def info(self) -> dict:
        return {"mode": "suricata", **self.tailer.info(), "flows_seen": self.flows_seen,
                "flows_ingested": self.flows_ingested, "alerts_seen": self.alerts_seen,
                "alerts_forwarded": self.alerts_forwarded, "recent_alerts": list(self.recent_alerts)}
