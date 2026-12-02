"""Parse uploaded log files (CSV, JSON, JSONL, TXT) into canonical records.

Supported inputs
* JSON / JSONL   — objects with app fields (event_type, source_ip, ...) or network fields
                   (src_ip, dst_ip, dst_port, protocol, ...). JSON may be a list or {"records": [...]}.
* CSV            — header row; network vs app decided per file from the headers.
* TXT / LOG      — one record per line: JSON, Apache/Nginx combined access log, or key=value
                   (firewall-style) lines.
"""
from __future__ import annotations

import csv
import io
import json
import re
from urllib.parse import unquote_plus, urlsplit

from .normalizer import normalize_app, normalize_net, parse_ts, valid_ip
from .signatures import scan

NET_HINTS = {"dst_ip", "dst_port", "dport", "destination_port", "protocol", "proto", "src_port", "sport", "dstip"}
APP_HINTS = {"event_type", "endpoint", "username", "status_code", "user_id", "method"}
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _kind(keys: set[str]) -> str:
    keys = {k.strip().lower().replace(" ", "_") for k in keys}
    net, app = len(keys & NET_HINTS), len(keys & APP_HINTS)
    return "network" if net > app else "app"


def _lower_keys(d: dict) -> dict:
    return {str(k).strip().lower().replace(" ", "_"): v for k, v in d.items()}


def access_line_to_events(m: re.Match, idx: int) -> list[dict]:
    ts = parse_ts(m.group("time"))
    ip = m.group("ip")
    url = m.group("url")
    path = urlsplit(url).path
    status = int(m.group("status"))
    method = m.group("method")
    base = {"ts": ts, "source_ip": ip, "endpoint": path[:200], "method": method, "status_code": status,
            "user_agent": m.group("ua"), "username": None if m.group("user") in ("-", None) else m.group("user")}
    out = [base | {"event_id": f"ACC-{idx}-r", "event_type": "http_request", "description": f"{method} {path} -> {status}",
                   "metadata": {"bytes_out": 0 if m.group("size") == "-" else int(m.group("size"))}}]
    lower = path.lower()
    if "login" in lower and method == "POST":
        out.append(base | {"event_id": f"ACC-{idx}-l", "event_type": "login_success" if status < 300 else "login_failed",
                           "description": "Login (from access log)", "metadata": {"derived_from": "access_log"}})
    elif status in (401, 403):
        out.append(base | {"event_id": f"ACC-{idx}-u", "event_type": "unauthorized_access",
                           "description": "Access denied (from access log)", "metadata": {"reason": f"http_{status}"}})
    if status == 404:
        out.append(base | {"event_id": f"ACC-{idx}-n", "event_type": "not_found", "description": "Not found (access log)"})
    if status >= 500:
        out.append(base | {"event_id": f"ACC-{idx}-e", "event_type": "app_error", "description": "Server error (access log)"})
    hits = scan(unquote_plus(url))
    if hits:
        worst = "high" if any(s == "high" for _, s in hits) else "medium"
        out.append(base | {"event_id": f"ACC-{idx}-s", "event_type": "suspicious_request",
                           "description": f"Attack signature in URL: {hits[0][0]}",
                           "metadata": {"patterns": [h[0] for h in hits], "signature_severity": worst,
                                        "samples": [unquote_plus(url)[:80]]}})
    return out


def parse(content: bytes, filename: str, log_type: str = "auto") -> tuple[list[dict], list[dict], int]:
    """Return (app_records, network_records, skipped) — raw dicts ready for normalisation."""
    text = content.decode("utf-8-sig", errors="replace")
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else "txt"
    rows: list[tuple[str, dict]] = []
    skipped = 0

    def add(obj: dict):
        nonlocal skipped
        if not isinstance(obj, dict):
            skipped += 1
            return
        obj = _lower_keys(obj)
        kind = log_type if log_type in ("app", "network") else _kind(set(obj))
        rows.append((kind, obj))

    if ext == "csv":
        reader = csv.DictReader(io.StringIO(text))
        file_kind = log_type if log_type in ("app", "network") else _kind(set(reader.fieldnames or []))
        for r in reader:
            rows.append((file_kind, _lower_keys(r)))
    elif ext == "json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                items = data.get("records") or data.get("events") or data.get("logs") or []
            else:
                items = data
            for obj in items:
                add(obj)
        except json.JSONDecodeError:
            ext = "jsonl"
    if ext in ("jsonl", "ndjson", "txt", "log"):
        for idx, line in enumerate(text.splitlines()):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("{"):
                try:
                    add(json.loads(line))
                    continue
                except json.JSONDecodeError:
                    pass
            m = ACCESS_RE.match(line)
            if m and log_type != "network":
                for ev in access_line_to_events(m, idx):
                    rows.append(("app", ev))
                continue
            kv = dict((k.lower(), v.strip('"')) for k, v in KV_RE.findall(line))
            if kv:
                add(kv)
            else:
                skipped += 1

    app = [r for k, r in rows if k == "app"]
    net = [r for k, r in rows if k == "network"]
    return app, net, skipped


def normalise_all(app: list[dict], net: list[dict], origin: str):
    a = [x for x in (normalize_app(r, origin) for r in app) if x]
    n = [x for x in (normalize_net(r, origin, capture_source="upload") for r in net) if x]
    bad = (len(app) - len(a)) + (len(net) - len(n))
    for rec in a:
        rec["event_id"] = f"U{origin.split(':')[-1]}-{rec['event_id']}"[:40]
    return a, n, bad


__all__ = ["parse", "normalise_all", "valid_ip"]
