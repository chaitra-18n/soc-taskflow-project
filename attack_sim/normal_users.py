"""Benign user simulator: realistic sessions with think-time, occasional typos.

    python -m attack_sim.normal_users --users 5 --duration 120
"""
from __future__ import annotations

import argparse
import random
import threading
import time

from .common import TaskFlowClient, default_target, jitter, sim_session

WORDS = ["report", "invoice", "sprint", "design", "review", "budget", "meeting", "deploy", "roadmap", "bugfix"]


def user_session(base: str, ip: str, idx: int, duration: float, pace: float = 1.0, register: bool = True) -> dict:
    username, password = f"user{idx:03d}", f"Passw0rd{idx:03d}"
    c = TaskFlowClient(base, ip, keep_alive=True, agent="browser")
    stats = {"requests": 0, "failed_logins": 0}
    end = time.time() + duration
    try:
        c.get("/")
        if register:
            c.register(username, f"{username}@example.com", password, f"User {idx}")
        while time.time() < end:
            if random.random() < 0.12:  # typo
                c.login(username, password + "x")
                stats["failed_logins"] += 1
                time.sleep(jitter(1.5 * pace))
            r = c.login(username, password)
            if r.status_code == 423:  # locked out after typos: a real user waits, they don't hammer the form
                time.sleep(jitter(90 * pace))
                continue
            if not r.ok:
                time.sleep(jitter(5 * pace))
                continue
            for _ in range(random.randint(3, 9)):
                if time.time() >= end:
                    break
                action = random.random()
                if action < 0.25:
                    c.get("/api/dashboard")
                elif action < 0.45:
                    c.get("/api/notes")
                elif action < 0.6:
                    c.send("POST", "/api/notes", {"title": f"{random.choice(WORDS)} {random.randint(1, 99)}",
                                                  "body": "Follow up with the team.", "priority": random.choice(["low", "normal", "high"])})
                elif action < 0.7:
                    notes = c.get("/api/notes").json().get("notes", [])
                    if notes:
                        c.send("PUT", f"/api/notes/{notes[0]['id']}", {"status": random.choice(["doing", "done"])})
                elif action < 0.8:
                    c.get("/api/search", params={"q": random.choice(WORDS)})
                elif action < 0.87:
                    c.send("PUT", "/api/profile", {"full_name": f"User {idx}", "email": f"{username}@example.com",
                                                   "bio": random.choice(["", "Engineer", "Analyst"])})
                elif action < 0.92:
                    c.send("POST", "/api/support", {"subject": "Question about tasks", "category": "feature",
                                                    "message": "How do I export my task list to CSV?"})
                else:
                    c.get("/api/activity")
                stats["requests"] += 1
                time.sleep(jitter(2.5 * pace))
            c.logout()
            time.sleep(jitter(4 * pace))
    except Exception as exc:  # network hiccup: keep the simulation going
        stats["error"] = str(exc)[:120]
    return stats


def run(users: int = 5, duration: float = 120, base: str | None = None, first_ip: int = 10, pace: float = 1.0,
        label_scenario: str = "normal_users") -> list[dict]:
    base = base or default_target()
    results: list[dict] = [{} for _ in range(users)]

    def worker(i):
        ip = f"127.0.0.{first_ip + i}"
        with sim_session(label_scenario, "benign", ip):
            results[i] = user_session(base, ip, first_ip + i, duration, pace) | {"ip": ip}

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(users)]
    for t in threads:
        t.start()
        time.sleep(0.3)
    for t in threads:
        t.join()
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--users", type=int, default=5)
    ap.add_argument("--duration", type=float, default=120)
    ap.add_argument("--target", default=None)
    ap.add_argument("--first-ip", type=int, default=10)
    a = ap.parse_args()
    for r in run(a.users, a.duration, a.target, a.first_ip):
        print(r)
