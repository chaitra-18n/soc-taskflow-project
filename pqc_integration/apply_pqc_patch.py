"""Adds the post-quantum login (ML-KEM-768 + ML-DSA-65) to TaskFlow.

Run from the PROJECT ROOT (the folder that contains target_app/ and soc_platform/):

    python apply_pqc_patch.py            (or:  python pqc_integration/apply_pqc_patch.py)

What it does (every edit is checked first; nothing is changed if an anchor is missing):
  1. copies pqc.py               -> target_app/backend/pqc.py
  2. copies pqc_login_client.py  -> scripts/pqc_login_client.py
  3. copies test_pqc.py          -> tests/test_pqc.py
  4. target_app/backend/routes/auth.py : login() can read decrypted PQC credentials; adds
        GET  /api/auth/pqc/key      and      POST /api/auth/pqc/login
  5. requirements.txt / .env.example : adds 'cryptography' and the PQC settings
The normal /api/auth/login keeps working, so the existing browser login is unchanged.
A backup of auth.py is saved as auth.py.bak_pqc.
"""
import shutil
import sys
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
AUTH = ROOT / "target_app" / "backend" / "routes" / "auth.py"

OLD_LOGIN = 'def login():\n    data = request.get_json(silent=True) or {}\n'
NEW_LOGIN = 'def login():\n    data = getattr(g, "pqc_payload", None) or request.get_json(silent=True) or {}\n'

ROUTES = '''

# ---------------------------------------------------------------- PQC login (ML-KEM-768 + ML-DSA-65 + AES-256-GCM)
from .. import pqc as _pqc  # noqa: E402


@bp.get("/pqc/key")
def pqc_key():
    """Public PQC key material: an ML-KEM-768 key signed with the server's ML-DSA-65 identity key."""
    if not _pqc.enabled():
        return jsonify(error="PQC login is disabled"), 404
    return jsonify(_pqc.server().public_info())


@bp.post("/pqc/login")
def pqc_login():
    """Login with credentials encrypted under ML-KEM-768. Runs the normal login() and signs the reply with ML-DSA-65."""
    if not _pqc.enabled():
        return jsonify(error="PQC login is disabled"), 404
    return _pqc.handle_login(
        request.get_json(silent=True) or {}, login,
        lambda payload: setattr(g, "pqc_payload", payload),
        lambda event, message, status, user, meta: ctx_log(event, message, status_code=status, user=user, metadata=meta),
        lambda: getattr(g, "user", None))
'''

ENV_NOTE = """
# --- Post-quantum login (optional) ---------------------------------------
# PQC_ENABLED=true                  # false = hide /api/auth/pqc/* endpoints
# PQC_KEM_ROTATE_SECONDS=3600       # how often the server makes a new ML-KEM key
# PQC_MAX_SKEW_SECONDS=60           # accepted clock difference for login requests
"""


def fail(msg):
    print("\nSTOPPED:", msg)
    print("No changes were made to auth.py. See PQC_SETUP.md, section 'Manual edits'.")
    sys.exit(1)


def main():
    for name in ("pqc.py", "pqc_login_client.py"):
        if not (HERE / name).exists():
            fail(f"{name} must be next to this script.")
    if not AUTH.exists():
        fail("run this from the project root; target_app/backend/routes/auth.py was not found.")
    text = AUTH.read_text(encoding="utf-8")
    if "pqc_login" in text:
        print("[skip] auth.py already patched")
        new = None
    else:
        if text.count(OLD_LOGIN) != 1:
            fail("could not find the expected start of login() in auth.py (the file differs from the one this patch expects).")
        new = text.replace(OLD_LOGIN, NEW_LOGIN) + ROUTES

    shutil.copy2(HERE / "pqc.py", ROOT / "target_app" / "backend" / "pqc.py")
    print("[ok]   copied target_app/backend/pqc.py")
    (ROOT / "scripts").mkdir(exist_ok=True)
    shutil.copy2(HERE / "pqc_login_client.py", ROOT / "scripts" / "pqc_login_client.py")
    print("[ok]   copied scripts/pqc_login_client.py")
    if (ROOT / "tests").is_dir() and (HERE / "test_pqc.py").exists():
        shutil.copy2(HERE / "test_pqc.py", ROOT / "tests" / "test_pqc.py")
        print("[ok]   copied tests/test_pqc.py")
    if new is not None:
        shutil.copy2(AUTH, AUTH.with_suffix(".py.bak_pqc"))
        AUTH.write_text(new, encoding="utf-8")
        print("[ok]   patched target_app/backend/routes/auth.py")

    req = ROOT / "requirements.txt"
    if req.exists() and "cryptography" not in req.read_text(encoding="utf-8").lower():
        with req.open("a", encoding="utf-8") as f:
            f.write("\ncryptography  # post-quantum login (ML-KEM / ML-DSA); needs a recent version\n")
        print("[ok]   added cryptography to requirements.txt")
    env = ROOT / ".env.example"
    if env.exists() and "PQC_ENABLED" not in env.read_text(encoding="utf-8"):
        with env.open("a", encoding="utf-8") as f:
            f.write(ENV_NOTE)
        print("[ok]   documented PQC settings in .env.example")
    print("\nDone. Next:  pip install -U cryptography   then restart TaskFlow and run:")
    print("  python scripts/pqc_login_client.py --username admin")


if __name__ == "__main__":
    main()
