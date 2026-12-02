"""End-to-end scenario runner — exercises the real running system and verifies
each stage of the pipeline through the SOC API. Writes docs/TEST_REPORT.md.

Prerequisites (separate terminals):
    python -m target_app.backend.app
    python -m soc_platform.backend.app          # as Administrator/root for live capture
    python scripts/mock_n8n.py                  # or a real n8n with the provided workflow
Then:
    python tests/e2e_scenarios.py --soc-user admin --soc-password <password>
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attack_sim import brute_force, conn_burst, port_scan, web_attacks  # noqa: E402
from attack_sim.common import TaskFlowClient, sim_session  # noqa: E402
from config import settings as S  # noqa: E402

RESULTS: list[dict] = []


class Soc:
    def __init__(self, base, user, password):
        self.b = base.rstrip("/")
        self.s = requests.Session()
        csrf = self.s.get(f"{self.b}/api/auth/csrf").json()["csrf_token"]
        r = self.s.post(f"{self.b}/api/auth/login", json={"username": user, "password": password}, headers={"X-CSRF-Token": csrf})
        r.raise_for_status()
        self.csrf = r.json()["csrf_token"]

    def get(self, path, **params):
        r = self.s.get(f"{self.b}{path}", params=params, timeout=10)
        r.raise_for_status()
        return r.json()

    def post(self, path, body=None):
        return self.s.post(f"{self.b}{path}", json=body or {}, headers={"X-CSRF-Token": self.csrf}, timeout=10)


def wait_for(fn, timeout=40, interval=1.0):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(interval)
    return last


def incident_for(soc, ip):
    items = soc.get("/api/incidents", ip=ip, limit=20)["items"]
    return items[0] if items else None


def record(n, title, input_activity, checks: dict, evidence: dict):
    ok = all(checks.values())
    RESULTS.append({"n": n, "title": title, "input": input_activity, "checks": checks, "evidence": evidence, "passed": ok})
    print(f"[{'PASS' if ok else 'FAIL'}] {n}. {title}  {checks}")


def logs(soc, ip, **kw):
    return soc.get("/api/application/logs", ip=ip, limit=200, **kw)["items"]


def net_logs(soc, ip):
    return soc.get("/api/network/logs", ip=ip, limit=1000)["items"]


def events(soc, ip):
    return soc.get("/api/events", ip=ip, limit=200)["items"]


def summarize_incident(soc, inc):
    if not inc:
        return {}
    d = soc.get(f"/api/incidents/{inc['id']}")
    det = d["detections"][-1] if d["detections"] else None
    return {"incident": {k: d["incident"][k] for k in ("incident_key", "category", "severity", "effective_severity", "event_types",
                                                        "event_count", "network_event_count", "app_event_count",
                                                        "correlation_rule", "risk_score", "explanation", "campaign_id")},
            "ml": ({"ml_class": det["ml_class"], "confidence": det["ml_confidence"], "anomaly_score": det["anomaly_score"],
                    "risk": det["risk_score"], "severity": det["severity"], "method": det["detection_method"],
                    "explanation": det["explanation"].get("ml"), "threat_category": det["threat_category"]} if det else None),
            "alert": d["alert"] and {k: d["alert"][k] for k in ("alert_key", "severity", "status", "threat_type", "occurrences")},
            "notifications": [{k: n[k] for k in ("status", "attempts", "last_error")} for n in d["notifications"]]}


def main(a):
    soc = Soc(a.soc, a.soc_user, a.soc_password)
    base = a.target
    blk = a.block
    ip = lambda last: f"127.0.{blk}.{last}"  # noqa: E731

    # 1 — normal registration
    uip = ip(10)
    with sim_session("e2e_registration", "benign", uip):
        c = TaskFlowClient(base, uip)
        uname = f"e2e{int(time.time()) % 100000}"
        r = c.register(uname, f"{uname}@example.com", "GoodPass123", "E2E User")
    time.sleep(2)
    ev = wait_for(lambda: [x for x in logs(soc, uip, event_type="user_registered") if x["username"] == uname])
    record(1, "Normal user registration", f"POST /api/auth/register as {uname} from {uip}",
           {"http_201": r.status_code == 201, "user_registered_logged": bool(ev), "no_password_in_log": "GoodPass123" not in json.dumps(ev),
            "no_incident": incident_for(soc, uip) is None},
           {"log": ev[0] if ev else None})

    # 2 — successful login + normal activity
    with sim_session("e2e_login", "benign", uip):
        r = c.login(uname, "GoodPass123")
        c.get("/api/dashboard"); c.send("POST", "/api/notes", {"title": "Prepare demo"}); c.send("PUT", "/api/profile", {"email": f"{uname}@example.com", "full_name": "E2E"})
    ev = wait_for(lambda: logs(soc, uip, event_type="login_success"))
    time.sleep(3)
    record(2, "Successful login", f"login as {uname}, open dashboard, create task, update profile",
           {"http_200": r.ok, "login_success_logged": bool(ev),
            "session_created_logged": bool(logs(soc, uip, event_type="session_created")),
            "profile_update_logged": bool(logs(soc, uip, event_type="profile_updated")), "no_alert": incident_for(soc, uip) is None},
           {"log": ev[0] if ev else None})

    # 3 — multiple failed logins
    bip = ip(66)
    victim = f"victim{int(time.time()) % 100000}"
    TaskFlowClient(base, uip).register(victim, f"{victim}@example.com", "Victim12345")
    res = brute_force.run(bip, victim, attempts=40, rate=8, base=base, scenario="e2e_brute_force")
    inc = wait_for(lambda: (i := incident_for(soc, bip)) and i.get("alert") and i)
    # network flows are emitted when connections close, so network evidence can trail the app logs by a few seconds
    wait_for(lambda: (i := incident_for(soc, bip)) and i["network_event_count"] > 0, timeout=20)
    s3 = summarize_incident(soc, inc)
    fails = logs(soc, bip, event_type="login_failed")
    record(3, "Multiple failed login attempts", f"40 wrong passwords for '{victim}' from {bip} at 8/s ({res['responses']})",
           {"failed_logins_logged": len(fails) >= 30, "lockout_logged": bool(logs(soc, bip, event_type="account_locked")),
            "app_agent_event": any(e["category"] == "repeated_failed_login" for e in events(soc, bip)),
            "incident_brute_force": bool(inc) and "Brute-Force" in inc["category"]},
           {"failed_login_logs": len(fails), "sample_log": fails[0] if fails else None,
            "security_events": [(e["category"], e["severity"], e["description"]) for e in events(soc, bip)], **s3})

    # 7 — correlated network + application events (same brute-force source)
    i3 = s3.get("incident", {})
    record(7, "Correlated network and application events", f"same brute-force run from {bip}",
           {"has_network_events": i3.get("network_event_count", 0) > 0, "has_app_events": i3.get("app_event_count", 0) > 0,
            "cross_source_rule": i3.get("correlation_rule") == "brute_force_correlated", "single_incident": len(soc.get("/api/incidents", ip=bip)["items"]) == 1},
           {"incident": i3})

    # 8 — threat classification (ML on that incident)
    ml = s3.get("ml") or {}
    record(8, "Threat classification (ML)", f"Threat Detection Agent evaluation of {i3.get('incident_key')}",
           {"ml_ran": ml.get("ml_class") is not None, "classified_brute_force": ml.get("ml_class") == "brute_force",
            "method_rule_plus_ml": ml.get("method") == "rule+ml", "explanation_present": bool(ml.get("explanation"))}, {"ml": ml})

    # 9 — alert generation (+ n8n)
    al = s3.get("alert") or {}
    notified = wait_for(lambda: next((n for n in summarize_incident(soc, inc)["notifications"] if n["status"] == "sent"), None),
                        timeout=30) or (summarize_incident(soc, inc)["notifications"] or [None])[0]
    record(9, "Alert generation", f"alert for {i3.get('incident_key')}",
           {"alert_created": bool(al), "severity_high_or_critical": al.get("severity") in ("high", "critical"),
            "no_duplicate_alerts": len([x for x in soc.get("/api/alerts", limit=500)["items"] if x["source_ip"] == bip]) == 1,
            "n8n_notification": (notified or {}).get("status") == "sent" if al.get("severity") == "critical" else True},
           {"alert": al, "notification": notified})

    # 4 — suspicious API requests
    wip = ip(77)
    res = web_attacks.run(wip, requests_n=32, rate=6, base=base, scenario="e2e_web_attack")
    inc = wait_for(lambda: (i := incident_for(soc, wip)) and i.get("latest_detection") and i)
    s4 = summarize_incident(soc, inc)
    sus = logs(soc, wip, event_type="suspicious_request")
    record(4, "Suspicious API requests", f"SQLi/XSS/traversal/cmd payloads, admin probes and IDOR from {wip} ({res['responses']})",
           {"suspicious_logged": len(sus) >= 5, "unauthorized_logged": bool(logs(soc, wip, event_type="unauthorized_access")),
            "app_agent_event": any(e["category"] == "suspicious_api_request" for e in events(soc, wip)),
            "incident_web_attack": bool(inc) and inc["category"] in ("Web Application Attack", "Multi-stage Attack (Recon → Exploitation)")},
           {"sample_log": sus[0] if sus else None, **s4})

    # 5 — port scan
    pip_ = ip(88)
    res = port_scan.run(pip_, "1-600", delay=0.005, base=base, scenario="e2e_port_scan")
    inc = wait_for(lambda: (i := incident_for(soc, pip_)) and i.get("latest_detection") and i)
    flows = wait_for(lambda: (f := net_logs(soc, pip_)) and len(f) >= 450 and f, timeout=20) or net_logs(soc, pip_)
    s5 = summarize_incident(soc, inc)
    record(5, "Port scanning (controlled)", f"TCP connect scan of ports 1-600 on the lab host from {pip_}",
           {"flows_captured": len(flows) >= 450,  # >=75% of the 600 probes at check time
            "rejected_flows": sum(1 for f in flows if f["status"] == "rejected") >= 400,
            "network_agent_port_scan": any(e["category"] == "port_scan" for e in events(soc, pip_)),
            "incident_port_scan": bool(inc) and inc["category"] == "Port Scan",
            "ml_port_scan": (s5.get("ml") or {}).get("ml_class") == "port_scan"},
           {"flows": len(flows), "sample_flow": flows[0] if flows else None, **s5})

    # 6 — connection burst
    dip = ip(99)
    res = conn_burst.run(dip, connections=300, seconds=8, base=base, scenario="e2e_conn_burst")
    inc = wait_for(lambda: (i := incident_for(soc, dip)) and i.get("latest_detection") and i)
    s6 = summarize_incident(soc, inc)
    record(6, "Unusual connection burst", f"300 short connections in 8s from {dip} ({res['requests']})",
           {"burst_event": any(e["category"] == "connection_burst" for e in events(soc, dip)),
            "incident_flood": bool(inc) and inc["category"] == "Traffic Flood / DoS Attempt",
            "ml_dos": (s6.get("ml") or {}).get("ml_class") == "dos_flood"},
           {"flows": len(net_logs(soc, dip)), **s6})

    # 7b — multi-stage (scan then exploit from the same source)
    mip = ip(111)
    port_scan.run(mip, "1-300", delay=0.002, base=base, scenario="e2e_multistage_scan")
    web_attacks.run(mip, requests_n=16, rate=6, base=base, scenario="e2e_multistage_exploit")
    inc = wait_for(lambda: (i := incident_for(soc, mip)) and i["correlation_rule"] == "multi_stage_attack" and i)
    record("7b", "Correlated multi-stage attack", f"port scan followed by web attacks from {mip}",
           {"one_incident": len(soc.get("/api/incidents", ip=mip)["items"]) == 1, "multi_stage_rule": bool(inc)},
           summarize_incident(soc, inc))

    # 10 — acknowledge & resolve + approved response
    alert = soc.get("/api/alerts", status="new", limit=500)["items"]
    target_alert = next((x for x in alert if x["source_ip"] == wip), alert[0] if alert else None)
    ack = soc.post(f"/api/alerts/{target_alert['id']}/acknowledge")
    block = soc.post(f"/api/alerts/{target_alert['id']}/respond", {"action": "block_ip", "confirm": True})
    time.sleep(6)  # target app refreshes its blocklist cache every 5s
    blocked = TaskFlowClient(base, wip).get("/api/health")
    unblock = soc.post(f"/api/alerts/{target_alert['id']}/respond", {"action": "unblock_ip", "confirm": True})
    bad_resolve = soc.post(f"/api/alerts/{target_alert['id']}/resolve", {"note": ""})
    res_ = soc.post(f"/api/alerts/{target_alert['id']}/resolve", {"note": "Verified payloads rejected by validation; source blocked then released.", "false_positive": False})
    after = soc.get(f"/api/alerts/{target_alert['id']}")
    record(10, "Alert acknowledgement and resolution", f"acknowledge, approve IP block, unblock, resolve alert {target_alert['alert_key']}",
           {"ack_200": ack.status_code == 200, "block_executed": block.status_code == 200, "blocked_ip_gets_403": blocked.status_code == 403,
            "blocked_request_logged": bool(wait_for(lambda: logs(soc, wip, event_type="blocked_request"), timeout=15)),
            "unblock_executed": unblock.status_code == 200, "resolve_requires_note": bad_resolve.status_code == 400,
            "resolved": res_.status_code == 200 and after["alert"]["status"] == "resolved",
            "incident_resolved": after["incident"]["status"] == "resolved"},
           {"alert_after": {k: after["alert"][k] for k in ("status", "acknowledged_by", "resolved_by", "resolution_note")},
            "response_actions": after["response_actions"]})

    # 11 — log upload (offline analysis)
    up = {}
    for f in sorted((ROOT / "datasets" / "samples").glob("*")):
        if f.suffix.lower() not in (".csv", ".json", ".jsonl", ".txt"):
            continue
        r = soc.s.post(f"{soc.b}/api/ingest/upload", files={"file": (f.name, f.read_bytes())}, data={"log_type": "auto"},
                       headers={"X-CSRF-Token": soc.csrf})
        up[f.name] = r.json().get("job_id")
    time.sleep(12)
    jobs = {j["id"]: j for j in soc.get("/api/ingest/jobs")["items"]}
    up_res = {n: {k: jobs[j][k] for k in ("status", "app_records", "network_records", "skipped", "security_events", "incidents")}
              for n, j in up.items() if j in jobs}
    record(11, "Log file upload (CSV / JSON / TXT)", f"uploaded {list(up)}",
           {"all_completed": all(v["status"] == "completed" for v in up_res.values()) and bool(up_res),
            "incidents_from_uploads": sum(v["incidents"] for v in up_res.values()) > 0}, {"jobs": up_res})

    # 12 — resilience: n8n unavailable must not break the pipeline
    agents = soc.get("/api/agents")
    record(12, "Agent health after all scenarios", "GET /api/agents",
           {"all_agents_alive": all(x["alive"] for x in agents["agents"]),
            "no_agent_errors": all(x["errors"] == 0 for x in agents["agents"])},
           {"agents": [{k: x[k] for k in ("display_name", "state", "processed", "emitted", "errors")} for x in agents["agents"]],
            "collectors": agents["collectors"]["capture_mode"]})

    overview = soc.get("/api/stats/overview")
    write_report(overview, a)


def write_report(overview, a):
    out = ROOT / "docs" / "TEST_REPORT.md"
    passed = sum(r["passed"] for r in RESULTS)
    lines = [f"# End-to-end test report", "",
             f"Generated {datetime.now().isoformat(timespec='seconds')} by `tests/e2e_scenarios.py` against the running system "
             f"(target {a.target}, SOC {a.soc}). **{passed}/{len(RESULTS)} scenarios passed.**", "",
             f"Network capture mode during the run: `{overview['capture_mode']}`. All attack traffic below is "
             "**simulated lab traffic** generated by `attack_sim/` against our own TaskFlow instance and captured live; "
             "it is labelled `simulated` in the dashboard.", "",
             "| # | Scenario | Result |", "|---|---|---|"]
    lines += [f"| {r['n']} | {r['title']} | {'PASS' if r['passed'] else 'FAIL'} |" for r in RESULTS]
    lines += ["", f"Dashboard overview after the run: {overview['total_network_events']} network events, "
                  f"{overview['total_application_events']} application events, {overview['total_threats_detected']} incidents, "
                  f"severity {overview['severity']}, {overview['open_alerts']} open alerts, {overview['active_agents']} active agents.", ""]
    for r in RESULTS:
        lines += [f"## {r['n']}. {r['title']} — {'PASS' if r['passed'] else 'FAIL'}", "", f"**Input activity:** {r['input']}", "",
                  "**Checks:**", ""] + [f"- {'✅' if v else '❌'} `{k}`" for k, v in r["checks"].items()] + [
                  "", "<details><summary>Evidence (logs → agent analysis → correlation → ML → alert)</summary>", "",
                  "```json", json.dumps(r["evidence"], indent=2, default=str)[:6000], "```", "</details>", ""]
    out.write_text("\n".join(lines), encoding="utf-8")
    (ROOT / "docs" / "test_results.json").write_text(json.dumps(RESULTS, indent=2, default=str), encoding="utf-8")
    print(f"report -> {out}  ({passed}/{len(RESULTS)} passed)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", default=S.TARGET_URL)
    ap.add_argument("--soc", default=S.SOC_URL)
    ap.add_argument("--soc-user", default="admin")
    ap.add_argument("--soc-password", required=True)
    ap.add_argument("--block", type=int, default=2, help="third octet for scenario source IPs (use a fresh one per run)")
    main(ap.parse_args())
