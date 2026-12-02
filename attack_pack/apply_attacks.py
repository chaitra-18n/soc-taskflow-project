"""Adds CSRF, privilege-escalation and man-in-the-middle detection.
Run from the project root:  python attack_pack/apply_attacks.py"""
import shutil
from pathlib import Path

here = Path(__file__).resolve().parent
edits = {}   # path -> new text; nothing is written unless every edit fits


def edit(path, anchor, new, where="after", marker=None):
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"STOPPED: {path} not found. Run this inside ~/major. Nothing was changed.")
    text = edits.get(p, p.read_text(encoding="utf-8"))
    if (marker or new) in text:
        return
    if text.count(anchor) != 1:
        raise SystemExit(f"STOPPED: {path} looks different than expected. Nothing was changed.")
    joined = anchor + new if where == "after" else new + anchor
    edits[p] = text.replace(anchor, joined)


# 1) Application Agent: the three rules
edit("soc_platform/backend/agents/application_agent.py",
     "        # 5) suspicious API requests (signature hits logged by the target app)\n",
     '''        # 4b) specific attacks, recognised by the reason TaskFlow logged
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

''', where="before", marker="4b) specific attacks")

# 2) Correlation Agent: name the incidents
edit("soc_platform/backend/agents/correlation_agent.py",
     '    ("port_scan", lambda t, s:',
     '''    ("mitm", lambda t, s: "mitm_suspected" in t, "Man-in-the-Middle (suspected)", "high",
     "the PQC client rejected the server's identity key"),
    ("privilege_escalation", lambda t, s: "privilege_escalation" in t, "Privilege Escalation Attempt", "high",
     "a normal user repeatedly requested admin-only functions"),
    ("csrf", lambda t, s: "csrf_attack" in t, "CSRF Attempt", "medium",
     "repeated state-changing requests without a valid CSRF token"),
''', where="before", marker='("csrf", lambda')

# 3) Alert Agent: recommended actions
edit("soc_platform/backend/agents/alert_agent.py", "PLAYBOOK = {\n",
     '''    "Man-in-the-Middle (suspected)": ["Do not enter credentials until the server key is verified",
                                      "Compare the server fingerprint and check the network path"],
    "Privilege Escalation Attempt": ["Review the account that requested admin pages",
                                     "Confirm that admin routes refused every request"],
    "CSRF Attempt": ["Check where the requests came from",
                     "Confirm that requests without a valid token were refused"],
''', marker='"CSRF Attempt": [')

# 4) TaskFlow: let the PQC client report a rejected key
auth = Path("target_app/backend/routes/auth.py")
if auth.is_file() and "/pqc/report" not in auth.read_text(encoding="utf-8"):
    edits[auth] = auth.read_text(encoding="utf-8").rstrip("\n") + '''


@bp.post("/pqc/report")
def pqc_report():
    """A PQC client reports that it refused a server key. Unverified: it is the client's claim."""
    ctx_log("unauthorized_access", "PQC client reported a rejected server key", status_code=403,
            metadata={"reason": "mitm_suspected", "reported_by": "pqc_client"})
    return jsonify(ok=True)
'''

# 5) PQC client: report, plus a safe simulation switch
client = "scripts/pqc_login_client.py"
edit(client, '    ap.add_argument("--no-pin-save", action="store_true", help="do not save a first-use pin")\n',
     '    ap.add_argument("--simulate-mitm", action="store_true", help="demo: pretend a different server key was pinned")\n',
     marker='"--simulate-mitm"')
edit(client, "    http, pins = Http(args.base), Pins(args.pin_file)\n",
     '''    if args.simulate_mitm:                    # in memory only: your real pin file is not touched
        pins.data = {args.base: "0" * 64}
        print("SIMULATION: pretending the pinned server key differs from the one received")
''', marker="SIMULATION: pretending")
edit(client, '            print(f"ABORTED: {exc}")\n',
     '''            try:
                token = http.get("/api/auth/csrf").json()["csrf_token"]
                sent = http.post("/api/auth/pqc/report", json={}, headers={"X-CSRF-Token": token}).status_code == 200
            except Exception:
                sent = False
            print("Reported to the SOC. No password was sent." if sent else "Could not report. No password was sent.")
''', marker="/api/auth/pqc/report")

for path, text in edits.items():
    shutil.copy(path, str(path) + ".bak_attacks")
    path.write_text(text, encoding="utf-8")
    print("[ok] patched", path)
shutil.copy(here / "new_attacks.py", "attack_sim/new_attacks.py")
print("[ok] added attack_sim/new_attacks.py")
