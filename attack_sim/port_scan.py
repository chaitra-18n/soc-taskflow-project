"""Controlled port scan of YOUR OWN host (loopback/private only).

    python -m attack_sim.port_scan --source-ip 127.0.0.88 --ports 1-1024
    python -m attack_sim.port_scan --syn          # raw SYN (half-open) scan, needs root/Npcap+admin

TCP-connect scan works everywhere without privileges. Equivalent nmap command
for the same lab test:  nmap -sT -p 1-1024 -S 127.0.0.88 127.0.0.1
"""
from __future__ import annotations

import argparse
import socket
import time
from urllib.parse import urlsplit

from .common import assert_lab_target, default_target, sim_session


def parse_ports(spec: str) -> list[int]:
    out = []
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.extend(range(int(a), int(b) + 1))
        elif part.strip():
            out.append(int(part))
    return [p for p in out if 0 < p < 65536]


def connect_scan(host: str, ports: list[int], source_ip: str | None, delay: float, timeout: float = 0.3) -> dict:
    open_ports = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if source_ip:
                s.bind((source_ip, 0))
            if s.connect_ex((host, p)) == 0:
                open_ports.append(p)
        except OSError:
            pass
        finally:
            s.close()
        if delay:
            time.sleep(delay)
    return {"open_ports": open_ports}


def syn_scan(host: str, ports: list[int], source_ip: str | None, delay: float) -> dict:
    from scapy.all import IP, TCP, send  # requires raw-socket privileges
    pkt_src = {"src": source_ip} if source_ip else {}
    for p in ports:
        send(IP(dst=host, **pkt_src) / TCP(sport=40000 + (p % 20000), dport=p, flags="S"), verbose=False)
        if delay:
            time.sleep(delay)
    return {"sent_syn": len(ports)}


def run(source_ip: str = "127.0.0.88", ports: str = "1-1024", delay: float = 0.002, syn: bool = False,
        base: str | None = None, scenario: str = "port_scan", label: str = "port_scan") -> dict:
    base = base or default_target()
    assert_lab_target(base)
    host = urlsplit(base).hostname
    plist = parse_ports(ports)
    t0 = time.time()
    with sim_session(scenario + ("_syn" if syn else ""), label, source_ip):
        res = syn_scan(host, plist, source_ip, delay) if syn else connect_scan(host, plist, source_ip, delay)
    return {"source_ip": source_ip, "ports_scanned": len(plist), "seconds": round(time.time() - t0, 2), **res}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-ip", default="127.0.0.88")
    ap.add_argument("--ports", default="1-1024")
    ap.add_argument("--delay", type=float, default=0.002)
    ap.add_argument("--syn", action="store_true")
    ap.add_argument("--target", default=None)
    a = ap.parse_args()
    print(run(a.source_ip, a.ports, a.delay, a.syn, a.target))
