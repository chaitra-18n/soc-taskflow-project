"""Connection-burst / request-flood simulator (bounded, lab only).

    python -m attack_sim.conn_burst --source-ip 127.0.0.99 --connections 300 --seconds 10
"""
from __future__ import annotations

import argparse
import threading
import time

from .common import TaskFlowClient, default_target, sim_session

PATHS = ["/api/health", "/api/auth/me", "/api/auth/csrf", "/"]


def run(source_ip: str = "127.0.0.99", connections: int = 300, seconds: float = 10.0, threads: int = 8,
        base: str | None = None, scenario: str = "conn_burst", label: str = "dos_flood") -> dict:
    base = base or default_target()
    connections = min(connections, 5000)  # hard safety cap
    done = {"ok": 0, "err": 0}
    lock = threading.Lock()
    per_thread = max(1, connections // threads)
    interval = seconds / per_thread if per_thread else 0

    def worker(tid):
        c = TaskFlowClient(base, source_ip, keep_alive=False, agent="tool")
        for i in range(per_thread):
            try:
                c.get(PATHS[(tid + i) % len(PATHS)], timeout=3)
                with lock:
                    done["ok"] += 1
            except Exception:
                with lock:
                    done["err"] += 1
            time.sleep(interval)

    t0 = time.time()
    with sim_session(scenario, label, source_ip):
        ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    return {"source_ip": source_ip, "requests": done, "seconds": round(time.time() - t0, 2)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-ip", default="127.0.0.99")
    ap.add_argument("--connections", type=int, default=300)
    ap.add_argument("--seconds", type=float, default=10)
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--target", default=None)
    a = ap.parse_args()
    print(run(a.source_ip, a.connections, a.seconds, a.threads, a.target))
