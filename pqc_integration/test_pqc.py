"""Tests for the PQC login (ML-KEM-768 + ML-DSA-65 + AES-256-GCM).

Copy to tests/test_pqc.py and run:   python -m pytest tests/test_pqc.py -q
They use a small stub Flask app (no database) that calls the REAL target_app.backend.pqc code and the REAL client code.
"""
import importlib.util
import re
import time
from pathlib import Path

import pytest

pytest.importorskip("flask")
from flask import Flask, g, jsonify, request  # noqa: E402

from target_app.backend import pqc  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pqc_login_client", ROOT / "scripts" / "pqc_login_client.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

USERS = {"admin": "Secret#123"}
BASE = "http://testserver"


class FlaskHttp:
    """Makes the Flask test client look like the requests-based Http class used by the real client."""

    class R:
        def __init__(self, r):
            self._r, self.status_code, self.headers, self.content = r, r.status_code, r.headers, r.data

        def json(self):
            return self._r.get_json()

    def __init__(self, client):
        self.c = client

    def get(self, path, **kw):
        return self.R(self.c.get(path))

    def post(self, path, json=None, headers=None):
        return self.R(self.c.post(path, json=json, headers=headers or {}))


@pytest.fixture()
def env(tmp_path):
    pqc.reset_for_tests()
    pqc.server(tmp_path / "pqc")
    app, events = Flask(__name__), []

    def stub_login():                                   # stands in for TaskFlow's real login()
        data = getattr(g, "pqc_payload", None) or request.get_json(silent=True) or {}
        ok = USERS.get(data.get("username")) == data.get("password")
        if ok:
            g.user = data["username"]
        return (jsonify(user=data.get("username")), 200) if ok else (jsonify(error="Invalid username or password"), 401)

    @app.get("/api/auth/csrf")
    def csrf():
        return jsonify(csrf_token="t")

    @app.get("/api/auth/pqc/key")
    def key():
        return jsonify(pqc.server().public_info())

    @app.post("/api/auth/pqc/login")
    def plogin():
        return pqc.handle_login(request.get_json(silent=True) or {}, stub_login,
                                lambda p: setattr(g, "pqc_payload", p),
                                lambda ev, msg, status, user, meta: events.append((ev, status, meta)),
                                lambda: getattr(g, "user", None))

    app.testing = True
    return app, events, FlaskHttp(app.test_client()), cli.Pins(tmp_path / "pins.json"), tmp_path


def quiet(*_a, **_k):
    pass


def key_info(http, pins):
    info = http.get("/api/auth/pqc/key").json()
    ki = cli.verify_server_key(info, pins, BASE)
    ki["sig_public"] = cli.b64d(info["sig_public_key"])
    return ki


def post_body(http, body):
    return http.post("/api/auth/pqc/login", json=body, headers={"X-CSRF-Token": "t"})


def test_sizes_match_the_standards():
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    sk = mlkem.MLKEM768PrivateKey.generate()
    shared, ct = sk.public_key().encapsulate()
    assert len(sk.public_key().public_bytes_raw()) == 1184 and len(ct) == pqc.KEM_CT_LEN == 1088 and len(shared) == 32
    assert len(mldsa.MLDSA65PrivateKey.generate().sign(b"x")) == 3309


def test_successful_login(env):
    app, events, http, pins, _ = env
    r = cli.pqc_login(http, "admin", "Secret#123", pins, BASE, say=quiet)
    assert r["ok"] and r["status"] == 200 and r["signature_valid"]
    assert any(e[0] == "pqc_login" and e[1] == 200 for e in events)


def test_wrong_password_is_still_signed(env):
    app, events, http, pins, _ = env
    r = cli.pqc_login(http, "admin", "nope", pins, BASE, say=quiet)
    assert r["status"] == 401 and r["signature_valid"] and not r["ok"]
    assert not any(e[0] == "pqc_login" for e in events)


def test_injection_text_in_password_roundtrips(env):
    app, events, http, pins, _ = env
    USERS["weird"] = "' OR 1=1 --"
    try:
        assert cli.pqc_login(http, "weird", "' OR 1=1 --", pins, BASE, say=quiet)["ok"]
    finally:
        USERS.pop("weird")


def test_tampered_ciphertext_is_rejected(env):
    app, events, http, pins, _ = env
    ki = key_info(http, pins)
    body, bind, _ = cli.encrypt_login(ki, "admin", "Secret#123")
    ct = bytearray(cli.b64d(body["ct"]))
    ct[10] ^= 0xFF
    body["ct"] = cli.b64e(bytes(ct))
    r = post_body(http, body)
    assert r.status_code == 400 and r.json()["reason"] == "decrypt_failed"
    assert any(e[0] == "pqc_login_failed" and e[2]["reason"] == "decrypt_failed" for e in events)


def test_replay_is_rejected(env):
    app, events, http, pins, _ = env
    ki = key_info(http, pins)
    body, bind, _ = cli.encrypt_login(ki, "admin", "Secret#123")
    assert post_body(http, body).status_code == 200
    again = post_body(http, body)
    assert again.status_code == 400 and again.json()["reason"] == "replayed"


def test_old_timestamp_is_rejected(env):
    app, events, http, pins, _ = env
    ki = key_info(http, pins)
    body, bind, _ = cli.encrypt_login(ki, "admin", "Secret#123", ts=time.time() - 500)
    r = post_body(http, body)
    assert r.status_code == 400 and r.json()["reason"] == "expired"


def test_unknown_key_and_bad_input(env):
    app, events, http, pins, _ = env
    ki = key_info(http, pins)
    body, bind, _ = cli.encrypt_login(ki, "admin", "Secret#123")
    assert post_body(http, dict(body, kid="deadbeefdeadbeef")).json()["reason"] == "unknown_key"
    assert post_body(http, {"kid": ki["kid"]}).json()["reason"] == "bad_request"
    assert post_body(http, dict(body, ct="***")).json()["reason"] == "bad_encoding"


def test_pin_mismatch_aborts_before_sending_credentials(env):
    app, events, http, pins, tmp = env
    pins.data[BASE] = "0" * 64
    with pytest.raises(cli.PQCClientError):
        cli.pqc_login(http, "admin", "Secret#123", pins, BASE, say=quiet)
    assert not events


def test_unsigned_kem_key_is_detected(env):
    app, events, http, pins, _ = env
    info = http.get("/api/auth/pqc/key").json()
    other = pqc.PQCServer(env[4] / "attacker")
    evil = other.public_info()
    info["kem_public_key"], info["kid"] = evil["kem_public_key"], evil["kid"]       # swapped ML-KEM key, old signature
    with pytest.raises(cli.PQCClientError):
        cli.verify_server_key(info, pins, BASE)


def test_response_signature_detects_tampering(env):
    app, events, http, pins, _ = env
    ki = key_info(http, pins)
    body, bind, _ = cli.encrypt_login(ki, "admin", "Secret#123")
    r = post_body(http, body)
    assert cli.verify_response(r, ki, bind)

    class Forged:
        status_code, headers, content = r.status_code, r.headers, r.content.replace(b"admin", b"root!")
    assert not cli.verify_response(Forged, ki, bind)
    assert not cli.verify_response(r, ki, "0" * 64)                                   # bound to a different request


def test_signing_identity_survives_restart(tmp_path):
    pqc.reset_for_tests()
    a = pqc.server(tmp_path / "k").sig_fingerprint
    pqc.reset_for_tests()
    assert pqc.server(tmp_path / "k").sig_fingerprint == a


def test_encrypted_body_never_trips_taskflows_request_inspection(env):
    """TaskFlow rejects requests whose JSON strings match these patterns (copied from security.py). Base64 must not."""
    patterns = [
        r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s*'|--\s*$|;\s*drop\s+table|\bsleep\s*\(|"
        r"\bbenchmark\s*\(|information_schema|\bxp_cmdshell\b|'\s*;\s*--)",
        r"(<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*img[^>]+src\s*=|<\s*svg[^>]*on\w+=|document\.cookie)",
        r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd|c:\\windows\\)",
        r"(;\s*(cat|ls|wget|curl|nc|bash|sh|powershell)\b|\|\s*(cat|ls|nc|bash|sh)\b|`[^`]+`|\$\([^)]+\))",
        r"(\{\{.*\}\}|\{%.*%\}|\$\{.*\})"]
    rx = [re.compile(p, re.I) for p in patterns]
    app, events, http, pins, _ = env
    ki = key_info(http, pins)
    for _ in range(300):
        body, _, _ = cli.encrypt_login(ki, "admin", "Secret#123")
        for field in body.values():
            assert not any(r.search(field) for r in rx)
