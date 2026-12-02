"""Live network capture with Scapy, reassembled into connection (flow) records.

Each TCP connection to the monitored host becomes one record when it ends:
    src_ip, src_port, dst_ip, dst_port, protocol, start ts, duration, packets,
    bytes, client data segments (request frequency), TCP flags seen and status:
        completed  handshake + FIN          established  long-lived, flushed while open
        rejected   SYN answered by RST      reset        RST after handshake
        half_open  SYN never completed (SYN scan / SYN flood signature)
UDP/ICMP packets are grouped into 2-second flows per 5-tuple.

Requirements: Linux/macOS → root or CAP_NET_RAW. Windows → Npcap installed with
"Support loopback traffic" enabled, run as Administrator; interface
`\\Device\\NPF_Loopback` is used automatically for 127.0.0.1 targets.
"""
from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from typing import Callable

log = logging.getLogger("soc.sniffer")

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
HALF_OPEN_TIMEOUT = 3.0
IDLE_TIMEOUT = 30.0
DATAGRAM_TIMEOUT = 2.0
MAX_FLOWS = 50_000


class Flow:
    __slots__ = ("client", "cport", "server", "sport", "proto", "start", "last", "packets", "bytes", "requests",
                 "flags", "syn", "synack", "established", "rst_by_server", "rst_by_client", "fin", "emitted_interim")

    def __init__(self, client, cport, server, sport, proto, ts):
        self.client, self.cport, self.server, self.sport, self.proto = client, cport, server, sport, proto
        self.start = self.last = ts
        self.packets = self.bytes = self.requests = self.syn = 0
        self.flags: set[str] = set()
        self.synack = self.established = self.rst_by_server = self.rst_by_client = False
        self.fin = 0
        self.emitted_interim = False

    def status(self) -> str:
        if self.proto != "TCP":
            return "completed"
        if self.rst_by_server and not self.established:
            return "rejected"
        if not self.established:
            return "half_open"
        if self.rst_by_client or self.rst_by_server:
            return "reset"
        return "completed" if self.fin else "established"

    def record(self) -> dict:
        return {"ts": round(self.start, 4), "end_ts": round(self.last, 4), "src_ip": self.client, "src_port": self.cport,
                "dst_ip": self.server, "dst_port": self.sport, "protocol": self.proto, "status": self.status(),
                "packets": self.packets, "bytes": self.bytes, "duration": round(self.last - self.start, 4),
                "tcp_flags": ",".join(sorted(self.flags)) or None, "syn_count": self.syn,
                "requests": self.requests, "capture_source": "scapy"}


class FlowSniffer:
    def __init__(self, on_flows: Callable[[list[dict]], None], target_host: str, exclude_ports: list[int],
                 iface: str | None = None):
        self.on_flows = on_flows
        self.target_host = target_host
        self.exclude_ports = set(exclude_ports)
        self.iface = iface
        self.flows: OrderedDict[tuple, Flow] = OrderedDict()
        self.lock = threading.Lock()
        self.sniffer = None
        self.running = False
        self.error: str | None = None
        self.packets_seen = self.flows_emitted = 0
        self._seen: OrderedDict = OrderedDict()  # duplicate-packet suppression (loopback double capture)
        self._flusher = None
        self._pending: list[Flow] = []

    # ------------------------------------------------------------ lifecycle
    def start(self) -> bool:
        try:
            from scapy.all import AsyncSniffer, conf, get_if_addr  # noqa: F401
        except Exception as exc:
            self.error = f"Scapy import failed: {exc}"
            return False
        try:
            iface = self.iface
            if iface is None and ipaddress.ip_address(self.target_host).is_loopback:
                iface = conf.loopback_name
            bpf = f"(tcp or udp or icmp) and host {self.target_host}"
            if self.exclude_ports:
                bpf += " and not (" + " or ".join(f"port {p}" for p in sorted(self.exclude_ports)) + ")"
            self.iface_used = str(iface or conf.iface)
            self.bpf = bpf
            try:
                self._launch(iface, bpf, None)
            except Exception as exc:
                if "filter" not in str(exc).lower():
                    raise
                # No libpcap/BPF compiler available: capture everything, filter in Python.
                self.bpf = f"python-side filter (BPF unavailable): {bpf}"
                self._launch(iface, None, self._py_filter)
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"[:300]
            log.warning("live capture unavailable: %s", self.error)
            try:
                if self.sniffer and self.sniffer.running:
                    self.sniffer.stop()
            except Exception:
                pass
            return False
        self.running = True
        self._flusher = threading.Thread(target=self._flush_loop, name="flow-flusher", daemon=True)
        self._flusher.start()
        log.info("live capture on %s filter=%r", self.iface_used, self.bpf)
        return True

    def _launch(self, iface, bpf, lfilter):
        from scapy.all import AsyncSniffer
        self.sniffer = AsyncSniffer(iface=iface, filter=bpf, lfilter=lfilter, prn=self._on_packet, store=False)
        self.sniffer.start()
        time.sleep(1.0)
        thread_exc = getattr(self.sniffer, "exception", None)
        if thread_exc:
            raise thread_exc
        if not self.sniffer.running:
            raise RuntimeError("sniffer thread exited (insufficient privileges or no capture driver?)")

    def _py_filter(self, pkt) -> bool:
        from scapy.layers.inet import IP, TCP, UDP
        if IP not in pkt:
            return False
        ip = pkt[IP]
        if self.target_host not in (ip.src, ip.dst):
            return False
        l4 = pkt[TCP] if TCP in pkt else (pkt[UDP] if UDP in pkt else None)
        if l4 is not None and (l4.sport in self.exclude_ports or l4.dport in self.exclude_ports):
            return False
        return True

    def stop(self):
        self.running = False
        try:
            if self.sniffer:
                self.sniffer.stop()
        except Exception:
            pass

    def info(self) -> dict:
        return {"mode": "scapy", "running": self.running and bool(self.sniffer and self.sniffer.running),
                "iface": getattr(self, "iface_used", None), "bpf": getattr(self, "bpf", None), "error": self.error,
                "packets_seen": self.packets_seen, "flows_emitted": self.flows_emitted, "active_flows": len(self.flows)}

    # ------------------------------------------------------------ packet path
    def _on_packet(self, pkt) -> None:
        try:
            from scapy.layers.inet import ICMP, IP, TCP, UDP
            if IP not in pkt:
                return
            ip = pkt[IP]
            ts = float(pkt.time)
            if TCP in pkt:
                t = pkt[TCP]
                sig = (ip.src, t.sport, ip.dst, t.dport, int(t.seq), int(t.ack), int(t.flags), len(t.payload))
                if self._dup(sig, ts):
                    return
                self.packets_seen += 1
                self._tcp(ip.src, t.sport, ip.dst, t.dport, int(t.flags), len(t.payload), ts)
            elif UDP in pkt or ICMP in pkt:
                proto = "UDP" if UDP in pkt else "ICMP"
                sport = pkt[UDP].sport if proto == "UDP" else None
                dport = pkt[UDP].dport if proto == "UDP" else None
                self.packets_seen += 1
                self._datagram(ip.src, sport, ip.dst, dport, proto, len(ip), ts)
        except Exception:
            log.debug("packet parse failed", exc_info=True)

    def _dup(self, sig, ts) -> bool:
        if sig in self._seen and ts - self._seen[sig] < 0.05:
            return True
        self._seen[sig] = ts
        if len(self._seen) > 20000:
            for _ in range(5000):
                self._seen.popitem(last=False)
        return False

    def _tcp(self, src, sport, dst, dport, flags, payload_len, ts):
        with self.lock:
            fwd, rev = (src, sport, dst, dport), (dst, dport, src, sport)
            if fwd in self.flows:
                flow, from_client = self.flows[fwd], True
            elif rev in self.flows:
                flow, from_client = self.flows[rev], False
            else:
                if flags & SYN and not flags & ACK:
                    flow, from_client = Flow(src, sport, dst, dport, "TCP", ts), True
                else:
                    # mid-stream packet: the side using the target host as destination is the client
                    if dport < sport:  # servers listen on the lower (well-known/service) port
                        flow, from_client = Flow(src, sport, dst, dport, "TCP", ts), True
                    else:
                        flow, from_client = Flow(dst, dport, src, sport, "TCP", ts), False
                    flow.established = True
                key = (flow.client, flow.cport, flow.server, flow.sport)
                self.flows[key] = flow
                if len(self.flows) > MAX_FLOWS:
                    self._emit([self.flows.popitem(last=False)[1]])
            flow.last = ts
            flow.packets += 1
            flow.bytes += payload_len
            names = {FIN: "FIN", SYN: "SYN", RST: "RST", PSH: "PSH", ACK: "ACK"}
            flow.flags.update(n for bit, n in names.items() if flags & bit)
            if flags & SYN and not flags & ACK:
                flow.syn += 1
            elif flags & SYN and flags & ACK and not from_client:
                flow.synack = True
            elif flags & ACK and from_client and flow.synack:
                flow.established = True
            if payload_len and from_client:
                flow.requests += 1
                flow.established = True
            if flags & RST:
                if from_client:
                    flow.rst_by_client = True
                else:
                    flow.rst_by_server = True
                self._finish(flow)
            elif flags & FIN:
                flow.fin += 1
                if flow.fin >= 2:
                    self._finish(flow)

    def _datagram(self, src, sport, dst, dport, proto, size, ts):
        with self.lock:
            key = (src, sport, dst, dport, proto)
            flow = self.flows.get(key)
            if flow is None:
                flow = Flow(src, sport, dst, dport, proto, ts)
                self.flows[key] = flow
            flow.last = ts
            flow.packets += 1
            flow.bytes += size

    def _finish(self, flow: Flow):
        key = (flow.client, flow.cport, flow.server, flow.sport)
        self.flows.pop(key, None)
        self._pending.append(flow)

    def _emit(self, flows: list[Flow]):
        if not flows:
            return
        recs = [f.record() for f in flows if f.client != f.server or f.cport != f.sport]
        self.flows_emitted += len(recs)
        try:
            self.on_flows(recs)
        except Exception:
            log.exception("flow callback failed")

    def _flush_loop(self):
        while self.running:
            time.sleep(1.0)
            now = time.time()
            done: list[Flow] = []
            with self.lock:
                done, self._pending = self._pending, []
                for key, f in list(self.flows.items()):
                    idle = now - f.last
                    if f.proto != "TCP" and idle > DATAGRAM_TIMEOUT:
                        done.append(self.flows.pop(key))
                    elif f.proto == "TCP" and not f.established and idle > HALF_OPEN_TIMEOUT:
                        done.append(self.flows.pop(key))
                    elif f.proto == "TCP" and idle > IDLE_TIMEOUT:
                        done.append(self.flows.pop(key))
            self._emit(done)
