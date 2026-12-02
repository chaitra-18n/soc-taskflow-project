"""SOC platform: preprocessing, detection agents, correlation, features, uploads."""
import time

import pytest

from soc_platform.backend.agents.application_agent import ApplicationAgent
from soc_platform.backend.agents.correlation_agent import CorrelationAgent, classify
from soc_platform.backend.agents.network_agent import NetworkAgent
from soc_platform.backend.database.db import init_db, session_scope
from soc_platform.backend.database.models import Incident, SecurityEvent
from soc_platform.backend.ml.features import compute_features
from soc_platform.backend.preprocessing import upload_parser
from soc_platform.backend.preprocessing.normalizer import normalize_app, normalize_net, parse_ts


@pytest.fixture(scope="module", autouse=True)
def db():
    init_db(verbose=False)


def app_rec(ip, et, ts, **kw):
    r = normalize_app({"ts": ts, "source_ip": ip, "event_type": et, "event_id": f"t-{ip}-{et}-{ts}", **kw})
    r["id"] = None
    return r


def flow(ip, port, ts, status="rejected"):
    return normalize_net({"ts": ts, "src_ip": ip, "dst_ip": "127.0.0.1", "dst_port": port, "status": status}, capture_source="scapy")


def test_parse_ts_formats():
    from datetime import datetime, timezone
    expected = datetime(2026, 11, 20, 10, tzinfo=timezone.utc).timestamp()
    assert parse_ts("2026-11-20T10:00:00Z") == expected
    assert parse_ts("20/Nov/2026:10:00:00 +0000") == expected
    assert parse_ts(expected * 1000) == expected  # epoch milliseconds


def test_normalizer_rejects_bad_ip():
    assert normalize_app({"ts": 1, "source_ip": "not-an-ip", "event_type": "login_failed"}) is None
    assert normalize_net({"ts": 1, "src_ip": "10.0.0.1", "action": "DROP", "proto": "6"})["status"] == "rejected"


def test_network_agent_port_scan_threshold_crossing():
    agent = NetworkAgent()
    t = time.time()
    out = []
    for p in range(1, 60):
        out += agent.analyse(flow("10.9.0.1", p, t + p * 0.01))
    cats = [e.category for e in out]
    assert cats.count("port_scan") == 2  # medium at 15 ports, high at 45 — not 45 duplicates
    assert "repeated_connection_attempts" in cats


def test_application_agent_bruteforce_and_compromise():
    agent = ApplicationAgent()
    t = time.time()
    out = []
    for i in range(6):
        out += agent.analyse(app_rec("10.9.0.2", "login_failed", t + i, username="bob"))
    out += agent.analyse(app_rec("10.9.0.2", "login_success", t + 7, username="bob", user_id=5))
    cats = {e.category: e for e in out}
    assert "repeated_failed_login" in cats
    assert cats["possible_account_compromise"].severity == "critical"


def test_correlation_merges_cross_source_events_into_one_incident():
    na, aa, ca = NetworkAgent(), ApplicationAgent(), CorrelationAgent()
    t = time.time()
    evs = []
    for i in range(45):
        evs += na.analyse(flow("10.9.0.3", 5001, t + i * 0.1, status="completed"))
    for i in range(6):
        evs += aa.analyse(app_rec("10.9.0.3", "login_failed", t + i, username="eve"))
    ids = {ca.correlate(e) for e in evs}
    assert len(ids) == 1
    with session_scope(write=False) as s:
        inc = s.get(Incident, ids.pop())
        assert inc.correlation_rule == "brute_force_correlated"
        assert inc.network_event_count > 0 and inc.app_event_count > 0
        assert s.query(SecurityEvent).filter_by(incident_id=inc.id).count() == len(evs)


def test_classify_rules():
    assert classify({"port_scan", "suspicious_api_request"}, set())[0] == "multi_stage_attack"
    assert classify({"port_scan", "connection_burst"}, set())[1] == "Port Scan"
    assert classify({"ml_anomaly"}, set())[0] == "ml_anomaly"


def test_features():
    t = 1000.0
    app = [{"ts": t + i, "event_type": "http_request", "endpoint": "/api/auth/login", "status_code": 401} for i in range(10)]
    app += [{"ts": t + i, "event_type": "login_failed", "username": f"u{i % 3}"} for i in range(10)]
    net = [{"dst_port": p, "status": "rejected"} for p in range(20)]
    f = compute_features(app, net, 60, 5001)
    assert f["app_failed_logins"] == 10 and f["app_distinct_usernames_failed"] == 3
    assert f["net_distinct_dst_ports"] == 20 and f["net_failed_ratio"] == 1.0 and f["app_4xx_ratio"] == 1.0


def test_upload_parsers():
    access = b'198.51.100.1 - - [20/Nov/2026:10:00:00 +0000] "GET /api/search?q=%27%20OR%201%3D1 HTTP/1.1" 400 5 "-" "x"\n'
    app, net, skipped = upload_parser.parse(access, "a.txt")
    assert {r["event_type"] for r in app} == {"http_request", "suspicious_request"}
    kv = b"ts=1795082400 src=198.51.100.2 dst=10.0.0.5 dport=22 proto=TCP action=DROP\n"
    app, net, _ = upload_parser.parse(kv, "fw.txt")
    assert net and net[0]["src"] == "198.51.100.2"
    csvb = b"timestamp,src_ip,dst_ip,dst_port,protocol,status\n2026-11-20T10:00:00Z,198.51.100.3,10.0.0.5,80,TCP,completed\n"
    app, net, _ = upload_parser.parse(csvb, "n.csv")
    a, n, bad = upload_parser.normalise_all(app, net, "upload:99")
    assert len(n) == 1 and n[0]["capture_source"] == "upload" and bad == 0
    js = b'{"records": [{"timestamp": "2026-11-20T10:00:00Z", "event_type": "login_failed", "source_ip": "198.51.100.4"}]}'
    app, net, _ = upload_parser.parse(js, "x.json")
    assert len(app) == 1
