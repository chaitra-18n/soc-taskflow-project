"""Shared helpers for the traffic simulators.

SAFETY: these tools only target the TaskFlow app you run yourself. They refuse
any target that is not a loopback or private (RFC1918) address.

Each simulated actor binds to its own loopback source address (127.0.0.x),
so the SOC sees distinct attacker / user IPs on a single laptop. Windows and
Linux route the whole 127.0.0.0/8 range to loopback; on macOS add aliases
first: `sudo ifconfig lo0 alias 127.0.0.5 up`.

Every run registers a *simulation session* with the SOC (scenario + label +
source IP), so the dashboard can label that traffic `simulated` instead of
`live`, and the ML dataset builder has ground truth.
"""
from __future__ import annotations

import ipaddress
import random
import socket
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import settings as S  # noqa: E402

USER_AGENTS = {
    "browser": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 SentinelSim",
    "tool": "python-requests/2.32 SentinelSim-AttackTool",
}


def assert_lab_target(url: str) -> None:
    host = urlsplit(url).hostname or ""
    try:
        addr = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError):
        raise SystemExit(f"Refusing to run: cannot resolve target host {host!r}")
    if not (addr.is_loopback or addr.is_private):
        raise SystemExit(f"Refusing to run against {addr}: simulators only target local/lab hosts you own.")


def source_ip_usable(ip: str) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((ip, 0))
        return True
    except OSError:
        return False


class SourceAddressAdapter(HTTPAdapter):
    def __init__(self, source_ip: str, **kw):
        self.source_ip = source_ip
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw["source_address"] = (self.source_ip, 0)
        return super().init_poolmanager(*a, **kw)


def make_session(source_ip: str | None, keep_alive: bool = True, agent: str = "browser") -> requests.Session:
    s = requests.Session()
    if source_ip:
        if not source_ip_usable(source_ip):
            print(f"[sim] WARNING: cannot bind {source_ip}; falling back to default source address")
        else:
            adapter = SourceAddressAdapter(source_ip, pool_connections=4, pool_maxsize=8)
            s.mount("http://", adapter)
            s.mount("https://", adapter)
    s.headers["User-Agent"] = USER_AGENTS[agent]
    if not keep_alive:
        s.headers["Connection"] = "close"  # attack tools typically open a new connection per attempt
    return s


class TaskFlowClient:
    def __init__(self, base_url: str, source_ip: str | None, keep_alive: bool = True, agent: str = "browser"):
        assert_lab_target(base_url)
        self.base = base_url.rstrip("/")
        self.s = make_session(source_ip, keep_alive, agent)
        self.csrf = None

    def _csrf(self):
        if not self.csrf:
            self.csrf = self.s.get(f"{self.base}/api/auth/csrf", timeout=5).json()["csrf_token"]
        return self.csrf

    def get(self, path, **kw):
        return self.s.get(f"{self.base}{path}", timeout=kw.pop("timeout", 5), **kw)

    def send(self, method, path, json=None, **kw):
        headers = kw.pop("headers", {}) | {"X-CSRF-Token": self._csrf()}
        r = self.s.request(method, f"{self.base}{path}", json=json, headers=headers, timeout=kw.pop("timeout", 5), **kw)
        if r.status_code == 403 and "CSRF" in r.text:
            self.csrf = None
        return r

    def register(self, username, email, password, full_name=""):
        return self.send("POST", "/api/auth/register", {"username": username, "email": email, "password": password,
                                                         "full_name": full_name})

    def login(self, username, password):
        r = self.send("POST", "/api/auth/login", {"username": username, "password": password})
        if r.ok:
            self.csrf = r.json().get("csrf_token", self.csrf)
        return r

    def logout(self):
        r = self.send("POST", "/api/auth/logout")
        self.csrf = r.json().get("csrf_token") if r.ok else None
        return r


@contextmanager
def sim_session(scenario: str, label: str, source_ip: str, soc_url: str | None = None):
    """Register a labelled simulation run with the SOC (best effort)."""
    soc = (soc_url or S.SOC_URL).rstrip("/")
    headers = {"X-Internal-Key": S.INTERNAL_API_KEY}
    sid = None
    try:
        r = requests.post(f"{soc}/api/sim/sessions", json={"scenario": scenario, "label": label, "source_ip": source_ip,
                                                           "started_at": time.time()}, headers=headers, timeout=3)
        sid = r.json().get("id") if r.ok else None
    except requests.RequestException:
        print("[sim] SOC not reachable — traffic will not be labelled as simulated")
    try:
        yield sid
    finally:
        if sid:
            try:
                requests.post(f"{soc}/api/sim/sessions/{sid}/end", headers=headers, timeout=3)
            except requests.RequestException:
                pass


def jitter(base: float, spread: float = 0.5) -> float:
    return max(0.0, random.uniform(base * (1 - spread), base * (1 + spread)))


def default_target() -> str:
    return S.TARGET_URL
