"""Feature extraction — ONE implementation used for training (offline dataset
builder) and inference (Threat Detection Agent), so there is no train/serve skew.

A sample = behaviour of one source IP over a trailing window (default 60s),
combining network-flow and application-log signals.

Deliberately excluded: bytes-per-connection and connection duration. In lab data
they fingerprint the *tool* that generated the traffic (near-constant per
simulator), which lets a model reach 100% accuracy without learning behaviour —
and then fail on the same attack sent by a different client. Volume anomalies
are covered by the Network Agent's rule instead.
"""
from __future__ import annotations

import statistics

FEATURES = [
    # network layer
    "net_conn_count", "net_conn_rate", "net_distinct_dst_ports", "net_failed_ratio", "net_half_open_count",
    "net_non_service_ports",
    # application layer
    "app_request_count", "app_request_rate", "app_failed_logins", "app_failed_login_ratio",
    "app_distinct_usernames_failed", "app_distinct_endpoints", "app_4xx_ratio", "app_5xx_count",
    "app_suspicious_count", "app_unauthorized_count", "app_not_found_count", "app_login_success",
    "app_mean_interarrival", "app_interarrival_cv",
]

FEATURE_DESCRIPTIONS = {
    "net_conn_count": "network connections in window", "net_conn_rate": "connections per second",
    "net_distinct_dst_ports": "distinct destination ports", "net_failed_ratio": "share of refused/reset connections",
    "net_half_open_count": "half-open (SYN-only) connections", "net_bytes_per_conn": "bytes per connection",
    "net_mean_duration": "mean connection duration (s)", "net_non_service_ports": "connections to non-service ports",
    "app_request_count": "API requests in window", "app_request_rate": "API requests per second",
    "app_failed_logins": "failed logins", "app_failed_login_ratio": "failed / total login attempts",
    "app_distinct_usernames_failed": "distinct usernames with failed logins",
    "app_distinct_endpoints": "distinct endpoints requested", "app_4xx_ratio": "share of 4xx responses",
    "app_5xx_count": "server errors", "app_suspicious_count": "attack-signature hits",
    "app_unauthorized_count": "access-control denials", "app_not_found_count": "404 responses",
    "app_login_success": "successful logins", "app_mean_interarrival": "mean seconds between requests",
    "app_interarrival_cv": "request timing irregularity (CV)",
}


def compute_features(app_rows: list[dict], net_rows: list[dict], window: float, service_port: int) -> dict:
    """`app_rows`/`net_rows` are dicts with the canonical field names, already
    filtered to one source IP and the window."""
    window = max(window, 1.0)
    f = dict.fromkeys(FEATURES, 0.0)

    n = len(net_rows)
    if n:
        f["net_conn_count"] = n
        f["net_conn_rate"] = n / window
        f["net_distinct_dst_ports"] = len({r.get("dst_port") for r in net_rows if r.get("dst_port") is not None})
        f["net_failed_ratio"] = sum(1 for r in net_rows if r.get("status") in ("rejected", "reset")) / n
        f["net_half_open_count"] = sum(1 for r in net_rows if r.get("status") == "half_open")
        f["net_non_service_ports"] = sum(1 for r in net_rows if r.get("dst_port") not in (None, service_port))

    reqs = [r for r in app_rows if r.get("event_type") == "http_request"]
    fails = [r for r in app_rows if r.get("event_type") == "login_failed"]
    succ = [r for r in app_rows if r.get("event_type") == "login_success"]
    f["app_request_count"] = len(reqs)
    f["app_request_rate"] = len(reqs) / window
    f["app_failed_logins"] = len(fails)
    f["app_login_success"] = len(succ)
    f["app_failed_login_ratio"] = len(fails) / (len(fails) + len(succ)) if (fails or succ) else 0.0
    f["app_distinct_usernames_failed"] = len({r.get("username") for r in fails})
    f["app_distinct_endpoints"] = len({r.get("endpoint") for r in reqs})
    if reqs:
        codes = [r.get("status_code") or 0 for r in reqs]
        f["app_4xx_ratio"] = sum(1 for c in codes if 400 <= c < 500) / len(reqs)
        f["app_5xx_count"] = sum(1 for c in codes if c >= 500)
    f["app_suspicious_count"] = sum(1 for r in app_rows if r.get("event_type") == "suspicious_request")
    f["app_unauthorized_count"] = sum(1 for r in app_rows if r.get("event_type") in ("unauthorized_access", "blocked_request"))
    f["app_not_found_count"] = sum(1 for r in app_rows if r.get("event_type") == "not_found")
    times = sorted(r["ts"] for r in reqs)
    if len(times) >= 3:
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.fmean(gaps)
        f["app_mean_interarrival"] = mean
        f["app_interarrival_cv"] = (statistics.pstdev(gaps) / mean) if mean > 0 else 0.0
    else:
        f["app_mean_interarrival"] = window  # "slow / sparse" sentinel
    return {k: float(v) for k, v in f.items()}


def has_activity(f: dict) -> bool:
    return f["net_conn_count"] > 0 or f["app_request_count"] > 0 or f["app_failed_logins"] > 0


def fetch_window(session, source_ip: str, end_ts: float, window: float, origin: str = "live"):
    """Load raw rows for one IP and window from the SOC database."""
    from ..database.models import AppLog, NetworkLog
    start = end_ts - window
    app = (session.query(AppLog.ts, AppLog.event_type, AppLog.username, AppLog.endpoint, AppLog.status_code)
           .filter(AppLog.source_ip == source_ip, AppLog.ts > start, AppLog.ts <= end_ts, AppLog.origin == origin).all())
    net = (session.query(NetworkLog.ts, NetworkLog.dst_port, NetworkLog.status, NetworkLog.bytes, NetworkLog.duration)
           .filter(NetworkLog.src_ip == source_ip, NetworkLog.ts > start, NetworkLog.ts <= end_ts,
                   NetworkLog.origin == origin).all())
    app_rows = [dict(ts=a[0], event_type=a[1], username=a[2], endpoint=a[3], status_code=a[4]) for a in app]
    net_rows = [dict(ts=n[0], dst_port=n[1], status=n[2], bytes=n[3], duration=n[4]) for n in net]
    return app_rows, net_rows
