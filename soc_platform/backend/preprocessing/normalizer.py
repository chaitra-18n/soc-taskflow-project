"""Log preprocessing: validate, normalise and type raw records from any collector
(live tail, live capture, telemetry, uploads) into the canonical app/network schema."""
from __future__ import annotations

import ipaddress
import re
import time
from datetime import datetime, timezone

APP_EVENT_ALIASES = {
    "login": "login_success", "login_ok": "login_success", "auth_success": "login_success",
    "login_failure": "login_failed", "auth_failed": "login_failed", "failed_login": "login_failed",
    "register": "user_registered", "signup": "user_registered", "request": "http_request",
    "error": "app_error", "forbidden": "unauthorized_access", "unauthorized": "unauthorized_access",
}
PROTOCOLS = {"6": "TCP", "17": "UDP", "1": "ICMP", "tcp": "TCP", "udp": "UDP", "icmp": "ICMP"}
NET_STATUS_ALIASES = {"accept": "completed", "allow": "completed", "allowed": "completed", "ok": "completed",
                      "drop": "rejected", "deny": "rejected", "denied": "rejected", "block": "rejected",
                      "reject": "rejected", "rst": "reset", "syn": "half_open", "s0": "half_open",
                      "sf": "completed", "rej": "rejected"}


def parse_ts(value) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e12 else v
    s = str(value).strip()
    try:
        v = float(s)
        return v / 1000.0 if v > 1e12 else v
    except ValueError:
        pass
    for fmt in (None, "%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d/%m/%Y %H:%M:%S",
                "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00")) if fmt is None else datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def valid_ip(value) -> str | None:
    if not value:
        return None
    s = str(value).strip()
    if s.startswith("::ffff:"):
        s = s[7:]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def to_int(value) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def to_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def snake(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")[:40]


def normalize_app(rec: dict, origin: str = "live") -> dict | None:
    ts = parse_ts(rec.get("ts") or rec.get("timestamp") or rec.get("time"))
    ip = valid_ip(rec.get("source_ip") or rec.get("ip") or rec.get("client_ip") or rec.get("src_ip"))
    etype = snake(rec.get("event_type") or rec.get("type") or rec.get("event") or "")
    if ts is None or ip is None or not etype:
        return None
    etype = APP_EVENT_ALIASES.get(etype, etype)
    meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
    return {
        "event_id": str(rec.get("event_id") or f"{origin}-{hash((ts, ip, etype, rec.get('endpoint')))}")[:40],
        "ts": ts, "event_type": etype, "level": str(rec.get("level") or "info")[:12],
        "user_id": to_int(rec.get("user_id")), "username": (str(rec["username"])[:64] if rec.get("username") else None),
        "source_ip": ip, "source_port": to_int(rec.get("source_port")),
        "method": (str(rec.get("method"))[:8] if rec.get("method") else None),
        "endpoint": (str(rec.get("endpoint") or rec.get("path") or "")[:200] or None),
        "status_code": to_int(rec.get("status_code") or rec.get("status")),
        "session": (str(rec.get("session"))[:16] if rec.get("session") else None),
        "user_agent": (str(rec.get("user_agent"))[:160] if rec.get("user_agent") else None),
        "description": str(rec.get("description") or etype)[:255], "meta": meta, "origin": origin,
    }


def normalize_net(rec: dict, origin: str = "live", capture_source: str | None = None) -> dict | None:
    ts = parse_ts(rec.get("ts") or rec.get("timestamp") or rec.get("time") or rec.get("start_time"))
    src = valid_ip(rec.get("src_ip") or rec.get("source_ip") or rec.get("src") or rec.get("srcip"))
    if ts is None or src is None:
        return None
    proto = str(rec.get("protocol") or rec.get("proto") or "TCP").strip()
    proto = PROTOCOLS.get(proto.lower(), proto.upper()[:8])
    status = snake(rec.get("status") or rec.get("action") or rec.get("state") or "completed")
    status = NET_STATUS_ALIASES.get(status, status if status in
                                    {"established", "completed", "rejected", "reset", "half_open", "request"} else "completed")
    duration = to_float(rec.get("duration") if rec.get("duration") is not None else (to_float(rec.get("duration_ms")) / 1000.0))
    nbytes = to_int(rec.get("bytes")) or ((to_int(rec.get("bytes_in")) or 0) + (to_int(rec.get("bytes_out")) or 0))
    flags = rec.get("tcp_flags") or rec.get("flags")
    syn = to_int(rec.get("syn_count"))
    if syn is None:
        syn = 1 if proto == "TCP" else 0
    meta = {k: rec[k] for k in ("method", "path", "http_status", "requests", "scenario", "label") if k in rec}
    if "status" in rec and isinstance(rec.get("status"), int):
        meta["http_status"] = rec["status"]
    return {
        "ts": ts, "end_ts": parse_ts(rec.get("end_ts")) or ts + duration,
        "src_ip": src, "dst_ip": valid_ip(rec.get("dst_ip") or rec.get("destination_ip") or rec.get("dst") or rec.get("dstip")),
        "src_port": to_int(rec.get("src_port") or rec.get("sport") or rec.get("source_port")),
        "dst_port": to_int(rec.get("dst_port") or rec.get("dport") or rec.get("destination_port")),
        "protocol": proto, "status": status, "packets": to_int(rec.get("packets")) or 1, "bytes": nbytes or 0,
        "duration": duration, "tcp_flags": (str(flags)[:32] if flags else None), "syn_count": syn,
        "capture_source": capture_source or str(rec.get("capture_source") or rec.get("source") or "upload")[:12],
        "origin": origin, "meta": meta,
    }


def now() -> float:
    return time.time()
