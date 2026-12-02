"""Tests for the CSRF and privilege-escalation rules. Local TaskFlow only.

    python -m attack_sim.new_attacks csrf
    python -m attack_sim.new_attacks privesc
"""
from __future__ import annotations

import argparse
import random
import time

from .common import TaskFlowClient, default_target, sim_session


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("attack", choices=["csrf", "privesc"])
    ap.add_argument("--source-ip", default=None)
    a = ap.parse_args()
    ip = a.source_ip or f"127.0.{random.randint(20, 200)}.{random.randint(2, 250)}"
    c = TaskFlowClient(default_target(), ip)          # refuses non-local targets
    codes = []
    with sim_session(a.attack, "web_attack", ip):
        user = f"lab{random.randint(10000, 99999)}"
        c.register(user, f"{user}@lab.local", "Probe12345")
        if not c.login(user, "Probe12345").ok:
            raise SystemExit("Test user could not sign in. Is TaskFlow running?")
        for _ in range(5):
            if a.attack == "csrf":                    # logged-in request with a forged token
                r = c.s.put(c.base + "/api/profile", json={"full_name": "x"},
                            headers={"X-CSRF-Token": "forged-token"}, timeout=5)
            else:                                     # normal user asking for an admin page
                r = c.get("/api/admin/users")
            codes.append(r.status_code)
            time.sleep(0.5)
    print(f"{a.attack} test from {ip}: responses {codes} (403 means TaskFlow refused it)")


if __name__ == "__main__":
    main()
