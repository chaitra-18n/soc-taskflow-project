#!/usr/bin/env python3
"""Post-quantum login client for TaskFlow (ML-KEM-768 + ML-DSA-65 + AES-256-GCM).

Examples (from the project root, TaskFlow running on port 5001):
    python scripts/pqc_login_client.py --username admin
    python scripts/pqc_login_client.py --username admin --password WrongPass --repeat 8     # PQC "brute force", the SOC still sees it
    python scripts/pqc_login_client.py --username admin --mode classic                      # normal login, for comparison

The first run pins the server's ML-DSA identity fingerprint in ~/.taskflow_pqc_pins.json (trust on first use).
Later runs refuse to continue if the fingerprint changes.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTO = "taskflow-pqc-login-v1"
KEM_ALG, SIG_ALG = "ML-KEM-768", "ML-DSA-65"
DEFAULT_PINS = Path.home() / ".taskflow_pqc_pins.json"


class PQCClientError(Exception):
    pass


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def key_signing_message(kid: str, kem_public: bytes) -> bytes:
    return b"taskflow-pqc/key|" + kid.encode() + b"|" + kem_public


def response_signing_message(status: int, ts: str, body: bytes, bind: str) -> bytes:
    return b"|".join([(PROTO + "/resp").encode(), str(status).encode(), str(ts).encode(),
                      hashlib.sha256(body).hexdigest().encode(), bind.encode()])


def derive_key(shared_secret: bytes, kid: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=(PROTO + "|" + kid).encode()).derive(shared_secret)


class Http:
    """Thin wrapper over requests.Session so the protocol code does not care about the transport."""

    def __init__(self, base: str, timeout: float = 10.0):
        import requests
        self.base, self.timeout, self.s = base.rstrip("/"), timeout, requests.Session()

    def get(self, path, **kw):
        return self.s.get(self.base + path, timeout=self.timeout, **kw)

    def post(self, path, json=None, headers=None):
        return self.s.post(self.base + path, json=json, headers=headers or {}, timeout=self.timeout)


class Pins:
    def __init__(self, path=DEFAULT_PINS):
        self.path = Path(path)
        try:
            self.data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.data = {}

    def check(self, base: str, fingerprint: str, save: bool = True) -> str:
        known = self.data.get(base)
        if known is None:
            if save:
                self.data[base] = fingerprint
                self.path.write_text(json.dumps(self.data, indent=2))
            return "pinned now (first use)"
        if known != fingerprint:
            raise PQCClientError(f"SERVER KEY CHANGED for {base}! pinned {known[:16]}..., got {fingerprint[:16]}... "
                                 f"Refusing to send credentials. (Delete {self.path} only if you reset the server keys.)")
        return "matches pinned key"


def verify_server_key(info: dict, pins: Pins, base: str, save_pin: bool = True) -> dict:
    """Check the ML-DSA signature on the server's ML-KEM key and the pinned identity fingerprint."""
    try:
        sig_pub = b64d(info["sig_public_key"])
        kem_pub = b64d(info["kem_public_key"])
        sig = b64d(info["kem_key_signature"])
        kid = str(info["kid"])
    except (KeyError, ValueError) as exc:
        raise PQCClientError("malformed key response from server") from exc
    if info.get("kem_alg") != KEM_ALG or info.get("sig_alg") != SIG_ALG:
        raise PQCClientError(f"unexpected algorithms: {info.get('kem_alg')} / {info.get('sig_alg')}")
    fingerprint = hashlib.sha256(sig_pub).hexdigest()
    pin_note = pins.check(base, fingerprint, save_pin)           # raises if the identity changed
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(sig_pub).verify(sig, key_signing_message(kid, kem_pub))
    except InvalidSignature as exc:
        raise PQCClientError("the ML-KEM key is NOT signed by the server identity key (possible man-in-the-middle)") from exc
    return {"kid": kid, "kem_public": kem_pub, "fingerprint": fingerprint, "pin_note": pin_note}


def encrypt_login(key_info: dict, username: str, password: str, ts: float | None = None, jti: str | None = None):
    """ML-KEM encapsulate + AES-256-GCM encrypt. Returns (request_body, bind, details)."""
    t0 = time.perf_counter()
    shared, ct = mlkem.MLKEM768PublicKey.from_public_bytes(key_info["kem_public"]).encapsulate()
    t_kem = (time.perf_counter() - t0) * 1000
    kid = key_info["kid"]
    nonce = os.urandom(12)
    plain = json.dumps({"username": username, "password": password, "ts": ts if ts is not None else time.time(),
                        "jti": jti or secrets.token_hex(16)}).encode()
    data = AESGCM(derive_key(shared, kid)).encrypt(nonce, plain, (PROTO + "|" + kid).encode())
    body = {"kid": kid, "ct": b64e(ct), "nonce": b64e(nonce), "data": b64e(data)}
    bind = hashlib.sha256(body["ct"].encode()).hexdigest()
    return body, bind, {"ct_bytes": len(ct), "plain_bytes": len(plain), "enc_bytes": len(data), "kem_ms": t_kem}


def verify_response(resp, key_info_or_pub, bind: str, max_age: int = 300) -> bool:
    """Verify the X-PQC-Signature header of a login reply."""
    sig_b64, ts = resp.headers.get("X-PQC-Signature"), resp.headers.get("X-PQC-Timestamp")
    if not sig_b64 or not ts:
        return False
    sig_pub = key_info_or_pub["sig_public"] if isinstance(key_info_or_pub, dict) else key_info_or_pub
    try:
        if abs(time.time() - int(ts)) > max_age:
            return False
        mldsa.MLDSA65PublicKey.from_public_bytes(sig_pub).verify(
            b64d(sig_b64), response_signing_message(resp.status_code, ts, resp.content, bind))
        return True
    except (InvalidSignature, ValueError):
        return False


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000


def pqc_login(http, username: str, password: str, pins: Pins, base: str = "", save_pin: bool = True, say=print) -> dict:
    """Full PQC login. Returns a result dict with status, signature check and timings."""
    t_all = time.perf_counter()
    t0 = time.perf_counter()
    csrf = http.get("/api/auth/csrf").json()["csrf_token"]
    say(f"[1] CSRF token ............ ok ({_ms(t0):.1f} ms)")

    t0 = time.perf_counter()
    info = http.get("/api/auth/pqc/key").json()
    ki = verify_server_key(info, pins, base, save_pin)
    ki["sig_public"] = b64d(info["sig_public_key"])
    say(f"[2] Server PQC key ........ {KEM_ALG} public key {len(ki['kem_public'])} B, signed by {SIG_ALG} "
        f"-> signature VALID, identity {ki['pin_note']} ({_ms(t0):.1f} ms)")
    say(f"    server identity fingerprint: {ki['fingerprint'][:32]}...")

    body, bind, det = encrypt_login(ki, username, password)
    say(f"[3] ML-KEM encapsulate .... ciphertext {det['ct_bytes']} B, shared secret 32 B ({det['kem_ms']:.2f} ms)")
    say(f"[4] AES-256-GCM encrypt ... credentials {det['plain_bytes']} B -> {det['enc_bytes']} B (key from HKDF-SHA256)")

    t0 = time.perf_counter()
    resp = http.post("/api/auth/pqc/login", json=body, headers={"X-CSRF-Token": csrf})
    t_post = _ms(t0)
    say(f"[5] POST /api/auth/pqc/login  HTTP {resp.status_code} ({t_post:.1f} ms)")

    t0 = time.perf_counter()
    valid = verify_response(resp, ki, bind)
    say(f"[6] Server reply signature . {'VALID' if valid else 'INVALID or MISSING'} ({SIG_ALG}, "
        f"{len(b64d(resp.headers['X-PQC-Signature'])) if resp.headers.get('X-PQC-Signature') else 0} B, {_ms(t0):.2f} ms)")
    try:
        payload = resp.json()
    except ValueError:
        payload = {}
    return {"status": resp.status_code, "ok": resp.status_code == 200 and valid, "signature_valid": valid,
            "json": payload, "total_ms": _ms(t_all), "post_ms": t_post, "sizes": det}


def classic_login(http, username: str, password: str, say=print) -> dict:
    t_all = time.perf_counter()
    csrf = http.get("/api/auth/csrf").json()["csrf_token"]
    t0 = time.perf_counter()
    resp = http.post("/api/auth/login", json={"username": username, "password": password}, headers={"X-CSRF-Token": csrf})
    say(f"[classic] POST /api/auth/login  HTTP {resp.status_code} ({_ms(t0):.1f} ms)")
    try:
        payload = resp.json()
    except ValueError:
        payload = {}
    return {"status": resp.status_code, "ok": resp.status_code == 200, "signature_valid": None, "json": payload,
            "total_ms": _ms(t_all), "post_ms": _ms(t0)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Post-quantum login client for TaskFlow")
    ap.add_argument("--base", default="http://127.0.0.1:5001", help="TaskFlow URL")
    ap.add_argument("--username", required=True)
    ap.add_argument("--password", default=os.environ.get("TASKFLOW_PASSWORD"), help="or env TASKFLOW_PASSWORD, or prompt")
    ap.add_argument("--mode", choices=["pqc", "classic"], default="pqc")
    ap.add_argument("--repeat", type=int, default=1, help="number of attempts (to demo brute force through PQC)")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between repeated attempts")
    ap.add_argument("--pin-file", default=str(DEFAULT_PINS))
    ap.add_argument("--no-pin-save", action="store_true", help="do not save a first-use pin")
    ap.add_argument("--simulate-mitm", action="store_true", help="demo: pretend a different server key was pinned")
    args = ap.parse_args(argv)
    password = args.password if args.password is not None else getpass.getpass("Password: ")

    http, pins = Http(args.base), Pins(args.pin_file)
    if args.simulate_mitm:                    # in memory only: your real pin file is not touched
        pins.data = {args.base: "0" * 64}
        print("SIMULATION: pretending the pinned server key differs from the one received")
    last = None
    for i in range(max(args.repeat, 1)):
        if args.repeat > 1:
            print(f"--- attempt {i + 1}/{args.repeat} ---")
        try:
            last = (pqc_login(http, args.username, password, pins, args.base, not args.no_pin_save)
                    if args.mode == "pqc" else classic_login(http, args.username, password))
        except PQCClientError as exc:
            print(f"ABORTED: {exc}")
            try:
                token = http.get("/api/auth/csrf").json()["csrf_token"]
                sent = http.post("/api/auth/pqc/report", json={}, headers={"X-CSRF-Token": token}).status_code == 200
            except Exception:
                sent = False
            print("Reported to the SOC. No password was sent." if sent else "Could not report. No password was sent.")
            return 2
        except Exception as exc:                                  # connection errors etc.
            print(f"ERROR: {exc}")
            return 3
        msg = last["json"].get("error") or last["json"].get("reason") or ""
        print(("LOGIN OK as " + args.username) if last["ok"] else f"LOGIN FAILED (HTTP {last['status']}) {msg}",
              f"| total {last['total_ms']:.1f} ms")
        if i + 1 < args.repeat:
            time.sleep(args.delay)
    return 0 if last and last["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
