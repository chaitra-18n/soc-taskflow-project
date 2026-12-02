"""AGENT 2 — Application Agent.

Consumes normalised application log events and detects, per source IP:

    repeated_failed_login        authentication failures in the window
    credential_stuffing          failures across many distinct usernames
    account_lockout              target app locked an account
    possible_account_compromise  successful login right after a failure streak
    unauthorized_access          401/403/IDOR/CSRF failures
    suspicious_api_request       attack signatures (SQLi, XSS, traversal, cmd-injection, SSTI)
    abnormal_request_rate        request frequency
    endpoint_enumeration         404 probing
    error_spike                  application errors triggered by one source
    session_anomaly              one user active from many IPs
"""
from __future__ import annotations

from collections import Counter, defaultdict

from ..config import SocConfig as C
from ..core.bus import Agent, broadcaster
from ..core.events import SecurityEventData, sev_max
from .common import LevelGate, Window, persist_event

FAIL_TYPES = {"login_failed"}
UNAUTH_TYPES = {"unauthorized_access", "blocked_request"}


class ApplicationAgent(Agent):
    name_key = "application_agent"
    display_name = "Application Agent"
    tick_interval = 30

    def __init__(self):
        super().__init__()
        self.windows: dict[tuple, Window] = defaultdict(lambda: Window(C.APP_WINDOW))
        self.user_ips: dict[tuple, Window] = defaultdict(lambda: Window(300))
        self.gate = LevelGate()

    def handle(self, message: dict) -> None:
        for rec in message["records"]:
            self.analyse(rec)

    def analyse(self, r: dict) -> list[SecurityEventData]:
        key = (r["origin"], r["source_ip"])
        win = self.windows[key]
        win.add(r["ts"], r)
        ts, et = r["ts"], r["event_type"]
        events = win.all()
        out: list[SecurityEventData] = []

        def emit(rule, levels, value, severities, desc, evidence, related, user_id=None, score=None, rearm=None):
            lvl = self.gate.check(key + (rule,), value, levels, ts, rearm=rearm or C.APP_WINDOW)
            if lvl is None:
                return
            ev = SecurityEventData(
                source_type="application", agent=self.name_key, source_ip=r["source_ip"], category=rule,
                description=desc, severity=severities[lvl], ts=ts, user_id=user_id, detection_method="rule",
                threat_score=score if score is not None else min(1.0, value / (levels[-1] * 1.5)),
                evidence=evidence | {"window_seconds": evidence.get("window_seconds", C.APP_WINDOW), "threshold": levels[0]},
                related_log_ids=[e.get("id") for e in related if e.get("id")][-50:], origin=r["origin"])
            persist_event(ev)
            out.append(ev)
            self.send({"type": "security_event", "event": ev})
            broadcaster.emit("security_event", ev.to_dict())

        fails = [e for e in events if e["event_type"] in FAIL_TYPES]

        # 1) repeated failed logins & 2) credential stuffing
        if et in FAIL_TYPES or et in {"login_failed_multiple", "account_locked"}:
            users = Counter(e.get("username") or "?" for e in fails)
            n = len(fails)
            if n >= C.APP_FAILED_LOGINS:
                emit("repeated_failed_login", [C.APP_FAILED_LOGINS, C.APP_FAILED_LOGINS * 3, C.APP_FAILED_LOGINS * 8],
                     n, ["medium", "high", "high"],
                     f"Repeated authentication failures: {n} failed logins in {C.APP_WINDOW}s against "
                     f"{len(users)} account(s)",
                     {"failed_logins": n, "usernames": dict(users.most_common(10)),
                      "unknown_user_attempts": sum(1 for e in fails if not (e.get("meta") or {}).get("user_exists", True))},
                     fails)
            if len(users) >= C.APP_DISTINCT_USERS:
                emit("credential_stuffing", [C.APP_DISTINCT_USERS, C.APP_DISTINCT_USERS * 4], len(users), ["high", "high"],
                     f"Credential stuffing pattern: failures across {len(users)} distinct usernames",
                     {"distinct_usernames": len(users), "usernames": list(users)[:20]}, fails)
        if et == "account_locked":
            emit("account_lockout", [1], 1, ["medium"],
                 f"Account '{r.get('username')}' locked by the application after repeated failures",
                 {"username": r.get("username"), "lock_seconds": (r.get("meta") or {}).get("lock_seconds")}, [r],
                 rearm=60)

        # 3) success after failure streak → possible compromise
        if et == "login_success":
            prior = [e for e in fails if e["ts"] <= ts]
            same_user = [e for e in prior if e.get("username") == r.get("username")]
            if len(prior) >= C.APP_FAILED_LOGINS:
                emit("possible_account_compromise", [1], 1, ["critical" if len(same_user) >= C.APP_FAILED_LOGINS else "high"],
                     f"Successful login as '{r.get('username')}' after {len(prior)} failed attempts "
                     f"({len(same_user)} on this account) from the same source",
                     {"username": r.get("username"), "prior_failures": len(prior), "same_account_failures": len(same_user)},
                     prior[-20:] + [r], user_id=r.get("user_id"), score=0.9, rearm=30)

        # 4) unauthorized access
        if et in UNAUTH_TYPES:
            unauth = [e for e in events if e["event_type"] in UNAUTH_TYPES]
            reasons = Counter((e.get("meta") or {}).get("reason", "unknown") for e in unauth)
            sev_floor = "high" if reasons.get("idor_attempt") or reasons.get("insufficient_role", 0) >= 3 else "medium"
            emit("unauthorized_access", [C.APP_UNAUTHORIZED, C.APP_UNAUTHORIZED * 5], len(unauth), [sev_floor, "high"],
                 f"Unauthorized access attempts: {len(unauth)} denied requests ({', '.join(f'{k}={v}' for k, v in reasons.most_common(3))})",
                 {"denied_requests": len(unauth), "reasons": dict(reasons),
                  "endpoints": dict(Counter(e.get("endpoint") for e in unauth).most_common(8))}, unauth,
                 user_id=r.get("user_id"))

        # 4b) specific attacks, recognised by the reason TaskFlow logged
        if et in UNAUTH_TYPES:
            for reason, rule, need, severity, label in (
                    ("csrf_failed", "csrf_attack", 3, "medium", "Possible CSRF: requests with a missing or forged token"),
                    ("insufficient_role", "privilege_escalation", 3, "high",
                     "Privilege escalation attempt: a normal user asked for admin functions"),
                    ("mitm_suspected", "mitm_suspected", 1, "high",
                     "Possible man-in-the-middle: PQC client rejected the server key")):
                hits = [e for e in events if (e.get("meta") or {}).get("reason") == reason]
                if (r.get("meta") or {}).get("reason") == reason and len(hits) >= need:
                    emit(rule, [need], len(hits), [severity], f"{label} ({len(hits)} time(s))",
                         {"count": len(hits), "endpoints": dict(Counter(e.get("endpoint") for e in hits).most_common(5))},
                         hits, user_id=r.get("user_id"), score=0.8)

        # 5) suspicious API requests (signature hits logged by the target app)
        if et == "suspicious_request":
            sus = [e for e in events if e["event_type"] == "suspicious_request"]
            patterns = Counter(p for e in sus for p in (e.get("meta") or {}).get("patterns", []))
            worst = sev_max(*[(e.get("meta") or {}).get("signature_severity", "medium") for e in sus])
            emit("suspicious_api_request", [1, 5, 20], len(sus), [worst, sev_max(worst, "high"), "high"],
                 f"Suspicious API requests: {len(sus)} attack signature hit(s) — "
                 f"{', '.join(f'{k}×{v}' for k, v in patterns.most_common(4))}",
                 {"hits": len(sus), "patterns": dict(patterns),
                  "endpoints": dict(Counter(e.get("endpoint") for e in sus).most_common(8)),
                  "samples": [s for e in sus[-3:] for s in (e.get("meta") or {}).get("samples", [])][:3]}, sus,
                 score=0.85 if worst == "high" else 0.6)

        # 6) abnormal request rate
        if et in {"http_request", "rate_anomaly"}:
            reqs = [e for e in win.since(ts - C.APP_RATE_WINDOW) if e["event_type"] == "http_request"]
            if len(reqs) >= C.APP_RATE_REQUESTS:
                emit("abnormal_request_rate", [C.APP_RATE_REQUESTS, C.APP_RATE_REQUESTS * 4], len(reqs), ["medium", "high"],
                     f"Abnormal request frequency: {len(reqs)} API requests in {C.APP_RATE_WINDOW}s",
                     {"requests": len(reqs), "window_seconds": C.APP_RATE_WINDOW,
                      "endpoints": dict(Counter(e.get("endpoint") for e in reqs).most_common(5))}, reqs)

        # 7) endpoint enumeration
        if et == "not_found":
            nf = [e for e in events if e["event_type"] == "not_found"]
            if len(nf) >= C.APP_NOT_FOUND:
                emit("endpoint_enumeration", [C.APP_NOT_FOUND, C.APP_NOT_FOUND * 4], len(nf), ["medium", "high"],
                     f"Endpoint enumeration: {len(nf)} requests for non-existent resources",
                     {"not_found": len(nf), "paths_sample": [e.get("endpoint") for e in nf[-10:]]}, nf)

        # 8) error spike
        if et == "app_error":
            errs = [e for e in events if e["event_type"] == "app_error"]
            if len(errs) >= C.APP_ERRORS:
                emit("error_spike", [C.APP_ERRORS, C.APP_ERRORS * 4], len(errs), ["low", "medium"],
                     f"Application error spike: {len(errs)} server errors triggered by this source",
                     {"errors": len(errs), "exceptions": dict(Counter((e.get('meta') or {}).get('exception') for e in errs))}, errs)

        # 9) one account used from many IPs (session anomaly)
        if et in {"login_success", "session_created"} and r.get("user_id"):
            uk = (r["origin"], r["user_id"])
            self.user_ips[uk].add(ts, r["source_ip"])
            ips = set(self.user_ips[uk].all())
            if len(ips) >= 3:
                emit("session_anomaly", [3, 6], len(ips), ["medium", "high"],
                     f"Account '{r.get('username')}' authenticated from {len(ips)} different IPs within 5 minutes",
                     {"user_id": r["user_id"], "username": r.get("username"), "ips": sorted(ips)[:10]}, [r],
                     user_id=r["user_id"])
        return out

    def on_tick(self) -> None:
        newest = max((w.newest() for w in self.windows.values()), default=0)
        for k in [k for k, w in self.windows.items() if newest - w.newest() > C.APP_WINDOW * 3]:
            self.windows.pop(k, None)
        self.gate.prune(newest, C.APP_WINDOW * 5)
