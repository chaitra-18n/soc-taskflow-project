"""Generate a LABELLED training corpus by running a randomised mix of benign users
and attacks against the live TaskFlow app while the SOC captures everything.

    python -m attack_sim.generate_training_data --minutes 6

Ground truth comes from the simulation-session registry (source IP + time span +
label). Afterwards build features and train:

    python scripts/train_models.py --build-dataset

DATA NOTE: this is application-generated lab traffic. Model metrics computed on
it describe separability of these simulated behaviours, NOT real-world performance.
"""
from __future__ import annotations

import argparse
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import brute_force, conn_burst, normal_users, port_scan, web_attacks


def attack_jobs(n_each: int, seed: int):
    rnd = random.Random(seed)
    jobs = []
    for _ in range(n_each):
        jobs.append(("brute_force", dict(attempts=rnd.randint(15, 80), rate=rnd.choice([0.7, 1.5, 3, 6, 10]),
                                         stuffing=rnd.random() < 0.4,
                                         username=rnd.choice(["admin", "root", "test", "victim", "support"]),
                                         keep_alive=rnd.random() < 0.4)))
        jobs.append(("port_scan", dict(ports=f"{rnd.randint(1, 200)}-{rnd.randint(260, 1400)}",
                                       delay=rnd.choice([0.0, 0.002, 0.01, 0.03]))))
        jobs.append(("web_attack", dict(requests_n=rnd.randint(10, 60), rate=rnd.choice([0.7, 1.5, 3, 6]),
                                        keep_alive=rnd.random() < 0.4)))
        jobs.append(("dos_flood", dict(connections=rnd.randint(120, 600), seconds=rnd.uniform(5, 15),
                                       threads=rnd.choice([4, 8, 12]))))
    rnd.shuffle(jobs)
    return jobs


def run_job(kind: str, kw: dict, ip: str):
    if kind == "brute_force":
        return brute_force.run(source_ip=ip, label="brute_force", scenario="train_brute_force", **kw)
    if kind == "port_scan":
        return port_scan.run(source_ip=ip, label="port_scan", scenario="train_port_scan", **kw)
    if kind == "web_attack":
        return web_attacks.run(source_ip=ip, label="web_attack", scenario="train_web_attack", **kw)
    return conn_burst.run(source_ip=ip, label="dos_flood", scenario="train_dos_flood", **kw)


def main(minutes: float, users: int, attacks_each: int, seed: int, ip_block: int):
    duration = minutes * 60
    stop_at = time.time() + duration
    benign = threading.Thread(target=normal_users.run, kwargs=dict(users=users, duration=duration, first_ip=10,
                                                                   label_scenario="train_normal_users"))
    power = threading.Thread(target=normal_users.run, kwargs=dict(users=2, duration=duration, first_ip=40, pace=0.35,
                                                                  label_scenario="train_power_users"))
    benign.start()
    power.start()
    jobs = attack_jobs(attacks_each, seed)
    gap = max(2.0, (duration - 30) / max(len(jobs), 1))
    with ThreadPoolExecutor(max_workers=3) as pool:
        for i, (kind, kw) in enumerate(jobs):
            if time.time() > stop_at - 20:
                break
            ip = f"127.0.{ip_block}.{10 + i}"
            pool.submit(run_job, kind, kw, ip)
            print(f"[gen] {kind:12s} from {ip} {kw}")
            time.sleep(random.uniform(gap * 0.6, gap * 1.2))
    benign.join()
    power.join()
    print("[gen] done")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--minutes", type=float, default=6)
    ap.add_argument("--users", type=int, default=8)
    ap.add_argument("--attacks-each", type=int, default=7)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--ip-block", type=int, default=1, help="third octet for attacker IPs (use a new one per run)")
    a = ap.parse_args()
    main(a.minutes, a.users, a.attacks_each, a.seed, a.ip_block)
