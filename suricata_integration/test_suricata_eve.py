"""Tests for the Suricata eve.json converters. Copy this file into the project's tests/ folder and run:

    pytest tests/test_suricata_eve.py -q
"""
from soc_platform.backend.collectors.suricata_eve import (SuricataCollector, alert_to_event, flow_status,
                                                          flow_to_record, parse_eve_ts)
from soc_platform.backend.preprocessing.normalizer import normalize_net

TARGET = "127.0.0.1"
EXCLUDE = {5000, 5678}


def flow(src="127.0.9.88", dport=5001, proto="TCP", ts_flags="1b", tc_flags="1b", pkts=(8, 6), byt=(900, 4000),
         state="closed", start="2026-11-22T10:00:00.250000+0000", end="2026-11-22T10:00:01.000000+0000", **tcp_extra):
    ev = {"timestamp": end, "flow_id": 1, "event_type": "flow", "src_ip": src, "src_port": 40000, "dest_ip": TARGET,
          "dest_port": dport, "proto": proto,
          "flow": {"pkts_toserver": pkts[0], "pkts_toclient": pkts[1], "bytes_toserver": byt[0],
                   "bytes_toclient": byt[1], "start": start, "end": end, "age": 1, "state": state}}
    if proto == "TCP":
        ev["tcp"] = {"tcp_flags": hex(int(ts_flags, 16) | int(tc_flags, 16))[2:], "tcp_flags_ts": ts_flags,
                     "tcp_flags_tc": tc_flags, "state": state, **tcp_extra}
    return ev


def test_timestamp_formats():
    assert abs(parse_eve_ts("2026-11-22T10:00:00.250000+0000") - parse_eve_ts("2026-11-22T10:00:00.250000+00:00")) < 1e-6
    assert parse_eve_ts("not a date") is None


def test_status_mapping():
    assert flow_status(flow(ts_flags="02", tc_flags="14", pkts=(1, 1), byt=(0, 0))) == "rejected"      # SYN -> RST/ACK
    assert flow_status(flow(ts_flags="02", tc_flags="00", pkts=(1, 0), byt=(0, 0), state="syn_sent")) == "half_open"
    assert flow_status(flow(ts_flags="1b", tc_flags="1b")) == "completed"                                # normal HTTP, FIN
    assert flow_status(flow(ts_flags="1a", tc_flags="12", state="established")) == "established"
    assert flow_status(flow(ts_flags="1a", tc_flags="1e")) == "reset"                                    # RST after handshake
    assert flow_status(flow(proto="UDP")) == "completed"


def test_record_passes_normalizer():
    rec = flow_to_record(flow(), TARGET, EXCLUDE)
    assert rec and rec["capture_source"] == "suricata" and rec["src_ip"] == "127.0.9.88"
    norm = normalize_net(rec, "live", "suricata")
    assert norm["status"] == "completed" and norm["dst_port"] == 5001
    assert norm["packets"] == 14 and norm["bytes"] == 4900 and abs(norm["duration"] - 0.75) < 1e-3
    assert norm["capture_source"] == "suricata"


def test_port_scan_flow_becomes_rejected_record():
    rec = flow_to_record(flow(dport=22, ts_flags="02", tc_flags="14", pkts=(1, 1), byt=(0, 0)), TARGET, EXCLUDE)
    assert normalize_net(rec, "live", "suricata")["status"] == "rejected"


def test_filters():
    assert flow_to_record(flow(dport=5000), TARGET, EXCLUDE) is None            # SOC's own port
    other = flow(); other["dest_ip"] = "10.1.1.1"
    assert flow_to_record(other, TARGET, EXCLUDE) is None                        # not the monitored host
    assert flow_to_record({"event_type": "http"}, TARGET, EXCLUDE) is None


def alert(sig="ET WEB_SERVER SQL Injection Attempt", sev=1, src="127.0.9.77", dst=TARGET):
    return {"timestamp": "2026-11-22T10:00:02.000000+0000", "flow_id": 9, "event_type": "alert", "src_ip": src,
            "src_port": 41000, "dest_ip": dst, "dest_port": 5001, "proto": "TCP",
            "alert": {"action": "allowed", "signature_id": 2006446, "signature": sig, "category": "Web Application Attack",
                      "severity": sev}}


def test_alert_conversion():
    a = alert_to_event(alert(), TARGET, EXCLUDE)
    assert a["src_ip"] == "127.0.9.77" and a["severity"] == 1 and a["signature_id"] == 2006446
    assert alert_to_event(alert(sig="SURICATA TCPv4 invalid checksum"), TARGET, EXCLUDE) is None   # engine noise
    reverse = alert_to_event(alert(src=TARGET, dst="127.0.9.77"), TARGET, EXCLUDE)               # response-side alert
    assert reverse["src_ip"] == "127.0.9.77"
    assert alert_to_event(alert(src="10.0.0.1", dst="10.0.0.2"), TARGET, EXCLUDE) is None


def test_collector_batches():
    class Agent:
        def __init__(self): self.msgs = []
        def submit(self, m): self.msgs.append(m)

    class Pipe:
        def __init__(self): self.network_agent, self.flows = Agent(), []
        def ingest_net(self, recs, origin, src): self.flows += recs; return len(recs)

    class FakeTailer:
        def __init__(self, name, path, cb, from_start=False): self.cb = cb
        def start(self): pass
        def stop(self): pass
        def info(self): return {"name": "suricata_eve_collector"}

    p = Pipe()
    c = SuricataCollector(p, "/tmp/eve.json", TARGET, EXCLUDE, tailer_factory=FakeTailer)
    c._on_batch([flow(), flow(dport=5000), {"event_type": "stats"}, alert(), alert(sig="SURICATA STREAM bad")])
    assert len(p.flows) == 1 and c.flows_seen == 2 and c.alerts_seen == 2 and c.alerts_forwarded == 1
    assert p.network_agent.msgs[0]["suricata_alerts"][0]["signature_id"] == 2006446
    assert c.info()["alerts_forwarded"] == 1
