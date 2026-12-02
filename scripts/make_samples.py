"""Create the sample upload files in datasets/samples/.

* app_logs_captured.jsonl / network_flows_captured.csv — slices of REAL captures from a lab
  simulation run (TaskFlow logs + Scapy flows), with the lab source IPs rewritten to the
  TEST-NET-3 documentation range (203.0.113.0/24) so they never collide with live sources.
* *_synthetic.* — hand-generated records in other formats (Apache access log, key=value
  firewall log, JSON array). Clearly synthetic; used to demonstrate the parsers.

    python scripts/make_samples.py
"""
import csv
import json
import random
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "datasets" / "samples"
SOC_DB = ROOT / "soc_platform" / "instance" / "soc.db"


def captured():
    con = sqlite3.connect(SOC_DB)
    sess = {r[0]: r for r in con.execute("select label, source_ip, started_at, ended_at from sim_sessions where ended_at is not null order by started_at")}
    pick = {lbl: next((r for r in con.execute("select label, source_ip, started_at, ended_at from sim_sessions where label=? and ended_at is not null "
                                                    "order by started_at", (lbl,))), None) for lbl in ("brute_force", "port_scan", "benign")}
    if not all(pick.values()):
        print("no simulation sessions captured yet; run attack_sim.generate_training_data first")
        return
    remap = {pick["brute_force"][1]: "203.0.113.50", pick["port_scan"][1]: "203.0.113.60", pick["benign"][1]: "203.0.113.10"}
    # application events (brute force + benign user)
    rows = []
    for lbl in ("brute_force", "benign"):
        _, ip, a, b = pick[lbl]
        b = a + 90 if lbl == "benign" else b
        rows += con.execute("select event_id, ts, event_type, level, user_id, username, source_ip, method, endpoint, status_code, "
                            "description, meta from app_logs where source_ip=? and ts between ? and ? and origin='live' order by ts",
                            (ip, a - 1, b + 2)).fetchall()
    with (OUT / "app_logs_captured.jsonl").open("w", encoding="utf-8") as fh:
        for r in sorted(rows, key=lambda r: r[1]):
            meta = json.loads(r[11] or "{}")
            meta.pop("traffic_class", None); meta.pop("scenario", None)
            fh.write(json.dumps({"event_id": f"S-{r[0]}", "timestamp": datetime.fromtimestamp(r[1], tz=timezone.utc).isoformat(),
                                 "event_type": r[2], "level": r[3], "user_id": r[4], "username": r[5], "source_ip": remap[r[6]],
                                 "method": r[7], "endpoint": r[8], "status_code": r[9], "description": r[10], "metadata": meta}) + "\n")
    _, ip, a, b = pick["port_scan"]
    flows = con.execute("select ts, src_ip, src_port, dst_ip, dst_port, protocol, status, packets, bytes, duration, tcp_flags "
                        "from network_logs where src_ip=? and ts between ? and ? order by ts", (ip, a - 1, b + 5)).fetchall()
    with (OUT / "network_flows_captured.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "status", "packets", "bytes", "duration", "tcp_flags"])
        for f in flows:
            w.writerow([datetime.fromtimestamp(f[0], tz=timezone.utc).isoformat(), remap[f[1]], *f[2:]])
    print(f"captured samples: {len(rows)} app events, {len(flows)} flows")


def synthetic():
    rnd = random.Random(3)
    t0 = time.time() - 3600
    stamp = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")  # noqa: E731
    lines = ["# SYNTHETIC Apache/Nginx combined access log for parser demonstration"]
    ua = '"Mozilla/5.0"'
    for i in range(40):  # benign browsing
        t = t0 + i * 20
        lines.append(f'198.51.100.7 - - [{stamp(t)}] "GET /api/dashboard HTTP/1.1" 200 812 "-" {ua}')
    for i in range(35):  # brute force
        t = t0 + 900 + i * 0.4
        lines.append(f'198.51.100.23 - - [{stamp(t)}] "POST /api/auth/login HTTP/1.1" 401 44 "-" "python-requests/2.32"')
    for i, p in enumerate(["/api/search?q=%27%20OR%201%3D1%20--", "/api/search?q=..%2F..%2Fetc%2Fpasswd",
                           "/api/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "/api/search?q=1%20UNION%20SELECT%20password%20FROM%20users"] * 3):
        lines.append(f'198.51.100.31 - - [{stamp(t0 + 1500 + i)}] "GET {p} HTTP/1.1" 400 52 "-" "sqlmap/1.8"')
    for i in range(20):
        lines.append(f'198.51.100.31 - - [{stamp(t0 + 1520 + i)}] "GET /api/{rnd.choice(["admin", "backup", ".env", "config", "old"])}{i} HTTP/1.1" 404 22 "-" "sqlmap/1.8"')
    (OUT / "access_log_synthetic.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    fw = ["# SYNTHETIC key=value firewall log (port scan from 198.51.100.44)"]
    for i, port in enumerate(range(20, 140)):
        fw.append(f'ts={t0 + 2000 + i * 0.05:.3f} src=198.51.100.44 sport={40000 + i} dst=10.0.0.5 dport={port} proto=TCP action={"ALLOW" if port in (22, 80, 443) else "DROP"} bytes=60 duration=0.001')
    (OUT / "firewall_kv_synthetic.txt").write_text("\n".join(fw) + "\n", encoding="utf-8")

    stuffing = [{"timestamp": t0 + 2500 + i * 0.5, "event_type": "login_failed", "source_ip": "198.51.100.66",
                 "username": f"user{rnd.randint(100, 999)}", "endpoint": "/api/auth/login", "method": "POST", "status_code": 401,
                 "description": "Failed login attempt (synthetic)", "metadata": {"reason": "unknown_user", "user_exists": False}}
                for i in range(30)]
    (OUT / "credential_stuffing_synthetic.json").write_text(json.dumps({"records": stuffing}, indent=1), encoding="utf-8")
    print("synthetic samples written")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    if SOC_DB.exists():
        captured()
    synthetic()
    sys.exit(0)
